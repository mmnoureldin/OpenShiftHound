package collector

// collector.go does the actual reading: for each resolved target it pages
// through the API ("list" with limit/continue) and streams every object to a
// JSON file, so memory stays low even on clusters with 100k+ objects.
//
// OUTPUT LAYOUT (one folder per run)
//
//	<output>/manifest.json                                  <- written by the caller
//	<output>/resources/core_pods.json
//	<output>/resources/security.openshift.io_securitycontextconstraints.json
//	...
//
// Each resources file looks like:
//
//	{"group":"","version":"v1","resource":"pods","kind":"Pod","namespaced":true,"items":[
//	{...pod 1...},
//	{...pod 2...}
//	]}

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/metadata"
)

// lastApplied is an annotation `kubectl/oc apply` adds containing the FULL
// object as last applied - for a Secret that includes the secret values!
// We always strip it so metadata-only collection really is metadata-only.
const lastApplied = "kubectl.kubernetes.io/last-applied-configuration"

// Options tunes a collection run.
type Options struct {
	OutputDir string // folder to write into (created if missing)
	Workers   int    // how many resource types to collect in parallel
	PageSize  int64  // objects per API request (the "limit" parameter)
}

// Result describes what happened for one resource type. It ends up in
// manifest.json so the analyzer (and you) can tell "empty" from "failed".
type Result struct {
	Group      string `json:"group"`
	Version    string `json:"version"`
	Resource   string `json:"resource"`
	Kind       string `json:"kind"`
	Namespaced bool   `json:"namespaced"`
	Why        string `json:"why"`
	File       string `json:"file,omitempty"`  // path relative to the output folder
	Count      int    `json:"count"`           // objects written
	Pages      int    `json:"pages"`           // API requests made (last pass)
	Complete   bool   `json:"complete"`        // true only if every page was read
	Error      string `json:"error,omitempty"` // why it is incomplete
	Skipped    string `json:"skipped,omitempty"`
	DurationMS int64  `json:"durationMs"`
}

// Collector holds the API clients and options. Create it with New.
type Collector struct {
	dyn  dynamic.Interface  // reads ANY resource as generic JSON (no per-type Go structs needed)
	meta metadata.Interface // reads only object metadata (used for Secrets)
	opts Options
	log  *slog.Logger
}

// New is a CONSTRUCTOR. Go has no special constructor syntax; by convention
// a function called New/NewX returns a ready-to-use value with defaults set.
func New(dyn dynamic.Interface, meta metadata.Interface, opts Options, log *slog.Logger) *Collector {
	if opts.Workers <= 0 {
		opts.Workers = 4
	}
	if opts.PageSize <= 0 {
		opts.PageSize = 500
	}
	if log == nil {
		log = slog.Default()
	}
	return &Collector{dyn: dyn, meta: meta, opts: opts, log: log}
}

// Run collects every target and returns one Result per target, in the same
// order as the input.
//
// CONCURRENCY (a "worker pool", the classic Go pattern)
//   - A goroutine is a very cheap thread started with the "go" keyword.
//   - A channel (chan int) is a typed pipe goroutines use to hand work over.
//   - We start N workers that each pull target indexes from the "jobs"
//     channel until it is closed, then exit.
//   - sync.WaitGroup counts running workers; Wait() blocks until all are done.
//
// Each worker writes to a DIFFERENT index of the results slice, so no two
// goroutines ever touch the same memory and no mutex (lock) is needed.
func (c *Collector) Run(ctx context.Context, targets []ResolvedTarget) []Result {
	results := make([]Result, len(targets))
	jobs := make(chan int)

	var wg sync.WaitGroup
	for w := 0; w < c.opts.Workers; w++ {
		wg.Add(1)
		go func() { // anonymous function, started as a goroutine
			defer wg.Done()       // "defer" runs this when the function returns, however it returns
			for i := range jobs { // receives until the channel is closed
				results[i] = c.collectOne(ctx, targets[i])
			}
		}()
	}

	for i := range targets {
		jobs <- i // blocks until a worker is free to take it
	}
	close(jobs) // tells workers there is no more work
	wg.Wait()
	return results
}

// collectOne handles a single resource type.
//
// GO NOTE: "(res Result)" is a NAMED RETURN value. It lets the deferred
// function below modify the result after the main body has finished - here
// to record the duration no matter which "return" was taken.
func (c *Collector) collectOne(ctx context.Context, t ResolvedTarget) (res Result) {
	start := time.Now()
	res = Result{
		Group: t.Group, Version: t.Version, Resource: t.Resource,
		Kind: t.Kind, Namespaced: t.Namespaced, Why: t.Why,
	}
	defer func() { res.DurationMS = time.Since(start).Milliseconds() }()

	// If the user pressed Ctrl+C, ctx is cancelled: skip remaining work.
	if err := ctx.Err(); err != nil {
		res.Skipped = "cancelled"
		return res
	}

	rel := filepath.Join("resources", fileName(t))
	w, err := newListWriter(filepath.Join(c.opts.OutputDir, rel), map[string]any{
		"group": t.Group, "version": t.Version, "resource": t.Resource,
		"kind": t.Kind, "namespaced": t.Namespaced,
	})
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.File = rel

	if t.MetadataOnly {
		err = c.listSecretsMetadata(ctx, t.GVR(), w, &res)
	} else {
		err = c.listFull(ctx, t.GVR(), w, &res)
	}
	// Always close: this writes the closing "]}" so the file is valid JSON
	// even when we stopped half-way. Keep the first error we saw.
	if cerr := w.Close(); err == nil {
		err = cerr
	}

	if err != nil {
		res.Error = err.Error()
		c.log.Warn("incomplete", "resource", groupResource(t), "objects", res.Count, "error", err)
		return res
	}
	res.Complete = true
	c.log.Info("collected", "resource", groupResource(t), "objects", res.Count, "pages", res.Pages)
	return res
}

// listFull pages through a resource with the dynamic client.
//
// PAGINATION: the API returns at most opts.Limit objects plus a "continue"
// token. We send the token back to get the next page, until it is empty.
// The token expires after a few minutes (HTTP 410 Gone); see explainListError.
func (c *Collector) listFull(ctx context.Context, gvr schema.GroupVersionResource, w *listWriter, res *Result) error {
	opts := metav1.ListOptions{Limit: c.opts.PageSize}
	for {
		// Calling List on Resource(gvr) without .Namespace(...) lists across
		// ALL namespaces for namespaced resources (like `oc get pods -A`).
		list, err := c.dyn.Resource(gvr).List(ctx, opts)
		if err != nil {
			return explainListError(err)
		}
		res.Pages++
		// Index-based loop: list.Items[i] is addressed in place instead of
		// copying each (potentially large) object into a loop variable.
		for i := range list.Items {
			obj := list.Items[i].Object // map[string]interface{} = the object's JSON
			sanitize(obj)
			if err := w.Write(obj); err != nil {
				return err
			}
			res.Count++
		}
		opts.Continue = list.GetContinue()
		if opts.Continue == "" {
			return nil
		}
	}
}

// listSecretsMetadata collects Secrets WITHOUT their values.
//
// The metadata client asks the server for "PartialObjectMetadata": only the
// metadata block (name, namespace, labels, annotations, owner references...).
// The data never crosses the network.
//
// IMPORTANT: this is a choice made by the client. RBAC cannot grant
// "metadata-only" access - an identity with list on secrets CAN read values
// with other tools. That's why the docs suggest --skip-secrets when the
// collector's role must not include secrets at all.
//
// The metadata response has no "type" field, so we first run one filtered
// query per known type (field selector "type=<t>") and remember each
// Secret's type by UID, then do a final unfiltered pass to write everything.
func (c *Collector) listSecretsMetadata(ctx context.Context, gvr schema.GroupVersionResource, w *listWriter, res *Result) error {
	typeByUID := make(map[types.UID]string)
	for _, st := range SecretTypes {
		// st is captured by the closure below. Since Go 1.22 each loop
		// iteration has its own copy of the loop variable, so this is safe.
		_, err := c.pageMetadata(ctx, gvr, "type="+st, func(item *metav1.PartialObjectMetadata) error {
			typeByUID[item.UID] = st
			return nil
		})
		if err != nil {
			// Typing is a nice-to-have; carry on with "unknown" types.
			c.log.Debug("secret type query failed", "type", st, "error", err)
		}
	}

	pages, err := c.pageMetadata(ctx, gvr, "", func(item *metav1.PartialObjectMetadata) error {
		typ := typeByUID[item.UID] // missing key => "" (zero value)
		if typ == "" {
			typ = "unknown"
		}
		meta := item.ObjectMeta // a copy of the struct...
		meta.ManagedFields = nil
		if meta.Annotations != nil {
			// ...but maps are references: copy before deleting so we never
			// mutate data owned by the client library.
			ann := make(map[string]string, len(meta.Annotations))
			for k, v := range meta.Annotations {
				if k != lastApplied {
					ann[k] = v
				}
			}
			meta.Annotations = ann
		}
		if err := w.Write(map[string]any{
			"apiVersion": "v1", "kind": "Secret", "type": typ, "metadata": meta,
		}); err != nil {
			return err
		}
		res.Count++
		return nil
	})
	res.Pages = pages
	return err
}

// pageMetadata pages through metadata-only results and calls fn for each item.
//
// GO NOTE: fn is a FUNCTION VALUE. Functions are first-class in Go: you can
// pass them as arguments, which lets one paging loop serve two different uses.
func (c *Collector) pageMetadata(ctx context.Context, gvr schema.GroupVersionResource, fieldSelector string,
	fn func(*metav1.PartialObjectMetadata) error) (int, error) {

	opts := metav1.ListOptions{Limit: c.opts.PageSize, FieldSelector: fieldSelector}
	pages := 0
	for {
		list, err := c.meta.Resource(gvr).List(ctx, opts)
		if err != nil {
			return pages, explainListError(err)
		}
		pages++
		for i := range list.Items {
			if err := fn(&list.Items[i]); err != nil {
				return pages, err
			}
		}
		opts.Continue = list.Continue
		if opts.Continue == "" {
			return pages, nil
		}
	}
}

// sanitize removes noisy or sensitive fields from a generic object in place:
//   - managedFields: server-side-apply bookkeeping, often half the object size
//   - the last-applied annotation: a full duplicate of the object
func sanitize(obj map[string]interface{}) {
	unstructured.RemoveNestedField(obj, "metadata", "managedFields")
	unstructured.RemoveNestedField(obj, "metadata", "annotations", lastApplied)
}

// explainListError adds a human hint to the most common API errors.
// apierrors.IsXxx helpers inspect the HTTP status the server returned.
func explainListError(err error) error {
	switch {
	case apierrors.IsForbidden(err):
		return fmt.Errorf("forbidden (RBAC does not allow list): %w", err)
	case apierrors.IsUnauthorized(err):
		return fmt.Errorf("unauthorized (token expired or invalid?): %w", err)
	case apierrors.IsResourceExpired(err), apierrors.IsGone(err):
		return fmt.Errorf("continue token expired mid-listing; re-run with a larger --page-size: %w", err)
	case apierrors.IsNotFound(err):
		return fmt.Errorf("API not found (removed after discovery?): %w", err)
	default:
		return err
	}
}

// fileName builds "core_pods.json", "security.openshift.io_securitycontextconstraints.json"...
func fileName(t ResolvedTarget) string {
	g := t.Group
	if g == "" {
		g = "core"
	}
	return g + "_" + t.Resource + ".json"
}

func groupResource(t ResolvedTarget) string {
	if t.Group == "" {
		return t.Resource
	}
	return t.Resource + "." + t.Group // same style as `oc get securitycontextconstraints.security.openshift.io`
}

// ---------------------------------------------------------------------------
// listWriter streams a JSON document of the form {...header..., "items":[ ... ]}
// one item at a time, so we never hold a whole resource type in memory.
// ---------------------------------------------------------------------------

type listWriter struct {
	f  *os.File
	bw *bufio.Writer // buffers small writes into big ones (much faster on disk)
	n  int           // items written so far
}

func newListWriter(path string, header map[string]any) (*listWriter, error) {
	// 0o750 / 0o600 are octal Unix permissions. The raw data reveals the
	// cluster's security posture, so files are readable by the owner only.
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	bw := bufio.NewWriter(f)

	// Trick: marshal the header as a normal JSON object, then drop its final
	// "}" and append the opening of the items array ourselves.
	hb, err := json.Marshal(header)
	if err != nil {
		f.Close()
		return nil, err
	}
	bw.Write(hb[:len(hb)-1]) // everything except the closing brace
	bw.WriteString(`,"items":[` + "\n")
	return &listWriter{f: f, bw: bw}, nil
}

// Write appends one item (anything encoding/json can marshal).
func (w *listWriter) Write(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if w.n > 0 {
		w.bw.WriteString(",\n")
	}
	if _, err := w.bw.Write(b); err != nil {
		return err
	}
	w.n++
	return nil
}

// Close finishes the JSON document, flushes the buffer and closes the file.
func (w *listWriter) Close() error {
	w.bw.WriteString("\n]}\n")
	if err := w.bw.Flush(); err != nil {
		w.f.Close()
		return err
	}
	return w.f.Close()
}
