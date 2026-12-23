package analyzer

// imagescan.go ingests the output of an external image scanner (Trivy) and
// links its *secret* findings onto the workloads that run the scanned image.
// OpenShiftHound does not open image layers itself; this correlates a real
// scanner's results into the attack graph, so "image X has a hardcoded secret"
// sits right next to "who can push/replace X" and "what runs X".
//
// Only secret findings are ingested (that is the gap this fills). Vulnerability
// counts are summarised for logging but not graphed.

import (
	"encoding/json"
	"strings"

	"github.com/mmnoureldin/OpenShiftHound/internal/graph"
)

// ImageReport is the distilled result of scanning one image.
type ImageReport struct {
	Image         string
	Secrets       []ImageSecret
	CriticalVulns int
	HighVulns     int
}

// ImageSecret is one secret the scanner found inside an image.
type ImageSecret struct {
	RuleID   string
	Title    string
	Severity string
}

// trivyReport mirrors the parts of `trivy image -f json` we use.
type trivyReport struct {
	ArtifactName string `json:"ArtifactName"`
	Results      []struct {
		Class   string `json:"Class"`
		Secrets []struct {
			RuleID   string `json:"RuleID"`
			Title    string `json:"Title"`
			Severity string `json:"Severity"`
		} `json:"Secrets"`
		Vulnerabilities []struct {
			Severity string `json:"Severity"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

// ParseTrivyReports decodes one Trivy JSON document, which may be a single
// report object or an array of them, into ImageReports.
func ParseTrivyReports(data []byte) ([]ImageReport, error) {
	trimmed := strings.TrimSpace(string(data))
	var raw []trivyReport
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(data, &raw); err != nil {
			return nil, err
		}
	} else {
		var one trivyReport
		if err := json.Unmarshal(data, &one); err != nil {
			return nil, err
		}
		raw = []trivyReport{one}
	}

	var out []ImageReport
	for _, r := range raw {
		rep := ImageReport{Image: r.ArtifactName}
		for _, res := range r.Results {
			for _, s := range res.Secrets {
				rep.Secrets = append(rep.Secrets, ImageSecret{RuleID: s.RuleID, Title: s.Title, Severity: s.Severity})
			}
			for _, v := range res.Vulnerabilities {
				switch strings.ToUpper(v.Severity) {
				case "CRITICAL":
					rep.CriticalVulns++
				case "HIGH":
					rep.HighVulns++
				}
			}
		}
		out = append(out, rep)
	}
	return out, nil
}

// AttachImageFindings links image-scanner secret findings onto the workloads and
// pods that run each scanned image, using the same best-effort image matching as
// the PulledBy pass. It returns the number of findings linked and the number of
// reports whose image matched no workload (so the caller can warn).
func AttachImageFindings(col *Collection, g *graph.Graph, reports []ImageReport) (linked, unmatched int) {
	// Build an index from image reference (several normalised keys) to the
	// holder node IDs that run it.
	index := map[string][]string{}
	addImages := func(holderID string, imgs []string) {
		for _, im := range imgs {
			for _, k := range imageKeys(im) {
				index[k] = append(index[k], holderID)
			}
		}
	}
	for _, o := range col.Get("", "pods") {
		addImages(graph.PodID(namespace(o), name(o)), containerImages(o))
	}
	for _, spec := range workloadKinds {
		for _, o := range col.Get(spec.group, spec.resource) {
			wid := graph.WorkloadID(namespace(o), spec.kind, name(o))
			addImages(wid, containerImages(podTemplateOf(o, spec.kind)))
		}
	}

	for _, rep := range reports {
		if len(rep.Secrets) == 0 {
			continue
		}
		holders := matchImageHolders(index, rep.Image)
		if len(holders) == 0 {
			unmatched++
			continue
		}
		for _, sec := range rep.Secrets {
			for _, holderID := range holders {
				id := graph.HardcodedSecretID(holderID, "image:"+shortRef(rep.Image)+"/"+sec.RuleID)
				g.AddNode(id, graph.KindHardcodedSecret, "image secret: "+sec.RuleID, map[string]any{
					"holder":          holderName(holderID),
					"detector":        sec.RuleID,
					"title":           sec.Title,
					"severity_source": sec.Severity,
					"image":           rep.Image,
					"from_image":      true,
					"embedded_secret": true,
				})
				g.AddEdge(holderID, id, graph.EdgeHasHardcodedSecret, map[string]any{
					"detector": sec.RuleID, "from_image": true,
				})
				if strings.EqualFold(sec.Severity, "CRITICAL") {
					g.MarkTierZero(id)
				}
				linked++
			}
		}
	}
	return linked, unmatched
}

// imageKeys returns the normalised match keys for an image reference.
func imageKeys(image string) []string {
	if image == "" {
		return nil
	}
	stripped := stripTagDigest(image)
	keys := []string{image, stripped}
	if lt := lastTwoSegments(stripped); lt != "" {
		keys = append(keys, lt)
	}
	return keys
}

// matchImageHolders finds the holders for a scanned image, most specific first.
func matchImageHolders(index map[string][]string, image string) []string {
	for _, k := range imageKeys(image) {
		if hs := index[k]; len(hs) > 0 {
			return dedupStrings(hs)
		}
	}
	return nil
}

func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// shortRef is a compact form of an image ref for use in a node ID (repo:tag
// without the registry host).
func shortRef(image string) string {
	if lt := lastTwoSegments(stripTagDigest(image)); lt != "" {
		return lt
	}
	return stripTagDigest(image)
}

// holderName turns a holder node ID back into a display name (best effort).
func holderName(id string) string {
	i := strings.LastIndex(id, "/")
	if i >= 0 && i+1 < len(id) {
		return id[i+1:]
	}
	return id
}
