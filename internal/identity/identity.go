// Package identity answers two questions before any collection starts:
//
//  1. "Who am I?"           -> WhoAmI   (what `oc whoami` does)
//  2. "What may I read?"    -> CanList  (what `oc auth can-i list <resource>` does)
//
// WHY THIS MATTERS
// A graph built by a low-privileged user is only a partial view of the
// cluster. If we can't list MachineConfigs, a missing "can write
// MachineConfigs" edge means "unknown", NOT "nobody can". Recording the
// identity and its access next to the data keeps the results honest.
//
// Both checks are "self" reviews: any authenticated user may ask the API
// server about their OWN identity and permissions, so these calls work even
// for a minimally-privileged account.
package identity

import (
	"context"
	"fmt"
	"sort"

	authnv1 "k8s.io/api/authentication/v1" // SelfSubjectReview  ("who am I")
	authzv1 "k8s.io/api/authorization/v1"  // SelfSubjectAccessReview ("can I")
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

// GO NOTE: the names before the import paths above (authnv1, authzv1, metav1)
// are import ALIASES. Many k8s packages are all called "v1", so aliases are the
// convention for telling them apart.

// Identity is who the API server thinks we are.
//
// The `json:"..."` text after each field is a STRUCT TAG. encoding/json reads
// it to decide the key name when converting to/from JSON. ",omitempty" means
// "leave the key out when the value is empty".
type Identity struct {
	Username string   `json:"username"`
	UID      string   `json:"uid,omitempty"`
	Groups   []string `json:"groups,omitempty"` // []string is a "slice": a growable list
	Method   string   `json:"method"`           // which API answered (for troubleshooting)
}

// WhoAmI asks the API server who the current credentials belong to.
//
// GO NOTE: context.Context is passed as the first argument to anything that
// does I/O. It carries cancellation (Ctrl+C) and deadlines down the call chain,
// so a slow API call stops promptly when the user aborts.
//
// kubernetes.Interface and dynamic.Interface are INTERFACES: a set of methods
// a value must have. Accepting interfaces (not concrete types) lets tests pass
// in fake clients instead of talking to a real cluster.
func WhoAmI(ctx context.Context, cs kubernetes.Interface, dyn dynamic.Interface) (Identity, error) {
	// Preferred: authentication.k8s.io/v1 SelfSubjectReview (Kubernetes 1.28+,
	// i.e. OpenShift 4.15+). It returns the username AND all groups, including
	// virtual ones like system:authenticated that grant a lot of access.
	ssr, err := cs.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authnv1.SelfSubjectReview{}, metav1.CreateOptions{})
	if err == nil {
		groups := append([]string(nil), ssr.Status.UserInfo.Groups...) // copy the slice
		sort.Strings(groups)
		return Identity{
			Username: ssr.Status.UserInfo.Username,
			UID:      ssr.Status.UserInfo.UID,
			Groups:   groups,
			Method:   "authentication.k8s.io/v1 SelfSubjectReview",
		}, nil
	}

	// Fallback for older clusters: OpenShift's special user name "~" always
	// means "the current user" (GET /apis/user.openshift.io/v1/users/~).
	// It does not list virtual groups, so the answer is less complete.
	usersGVR := schema.GroupVersionResource{Group: "user.openshift.io", Version: "v1", Resource: "users"}
	u, err2 := dyn.Resource(usersGVR).Get(ctx, "~", metav1.GetOptions{})
	if err2 != nil {
		return Identity{}, fmt.Errorf("who-am-i failed (SelfSubjectReview: %v; users/~: %w)", err, err2)
	}
	// u is an *unstructured.Unstructured: a generic map[string]interface{}
	// view of any Kubernetes object. NestedStringSlice safely digs into it and
	// returns (value, found, error); we ignore found/error with "_" because an
	// empty group list is an acceptable answer here.
	groups, _, _ := unstructured.NestedStringSlice(u.Object, "groups")
	sort.Strings(groups)
	return Identity{
		Username: u.GetName(),
		UID:      string(u.GetUID()),
		Groups:   groups,
		Method:   "user.openshift.io/v1 users/~ (groups may be incomplete)",
	}, nil
}

// Access is the answer to "may I list <group>/<resource> in all namespaces?".
type Access struct {
	Group    string `json:"group"`
	Resource string `json:"resource"`
	Allowed  bool   `json:"allowed"`
	Reason   string `json:"reason,omitempty"`
	Error    string `json:"error,omitempty"` // set if the check itself failed
}

// CanList runs one SelfSubjectAccessReview per resource, with verb "list" and
// no namespace (= cluster-wide), because the collector lists across all
// namespaces at once.
//
// A user might be able to list pods in SOME namespaces but not cluster-wide.
// This check would report "not allowed"; per-namespace collection is a
// possible future improvement for low-privilege runs.
func CanList(ctx context.Context, cs kubernetes.Interface, resources []schema.GroupResource) []Access {
	// make([]T, 0, n) creates an empty slice with room for n items, avoiding
	// re-allocation as we append.
	out := make([]Access, 0, len(resources))

	// "for _, x := range list" iterates; "_" discards the index.
	for _, gr := range resources {
		review := &authzv1.SelfSubjectAccessReview{
			Spec: authzv1.SelfSubjectAccessReviewSpec{
				ResourceAttributes: &authzv1.ResourceAttributes{
					Verb:     "list",
					Group:    gr.Group, // "" means the core API group (pods, secrets, ...)
					Resource: gr.Resource,
				},
			},
		}
		a := Access{Group: gr.Group, Resource: gr.Resource}
		res, err := cs.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, review, metav1.CreateOptions{})
		if err != nil {
			a.Error = err.Error()
		} else {
			a.Allowed = res.Status.Allowed
			a.Reason = res.Status.Reason
		}
		out = append(out, a)
	}
	return out
}
