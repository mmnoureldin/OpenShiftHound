package analyzer

// inventory is a set of lookups built once from the collection and shared by
// the RBAC, SCC and OpenShift passes. It answers questions like "every
// namespace", "the service accounts in namespace X", "all secrets in X" —
// which the passes need to expand cluster-wide and wildcard permissions.
type inventory struct {
	namespaces  []string
	users       []string
	groups      []string
	sas         []saRef
	sasByNS     map[string][]string
	secretsByNS map[string][]string
	podsByNS    map[string][]string
}

type saRef struct{ ns, name string }

func buildInventory(c *Collection) *inventory {
	inv := &inventory{
		sasByNS:     map[string][]string{},
		secretsByNS: map[string][]string{},
		podsByNS:    map[string][]string{},
	}
	seenNS := map[string]bool{}
	addNS := func(ns string) {
		if ns != "" && !seenNS[ns] {
			seenNS[ns] = true
			inv.namespaces = append(inv.namespaces, ns)
		}
	}

	for _, o := range c.Get("", "namespaces") {
		addNS(name(o))
	}
	for _, o := range c.Get("project.openshift.io", "projects") {
		addNS(name(o))
	}
	for _, o := range c.Get("user.openshift.io", "users") {
		inv.users = append(inv.users, name(o))
	}
	for _, o := range c.Get("user.openshift.io", "groups") {
		inv.groups = append(inv.groups, name(o))
	}
	for _, o := range c.Get("", "serviceaccounts") {
		ns, nm := namespace(o), name(o)
		addNS(ns)
		inv.sas = append(inv.sas, saRef{ns, nm})
		inv.sasByNS[ns] = append(inv.sasByNS[ns], nm)
	}
	for _, o := range c.Get("", "secrets") {
		ns, nm := namespace(o), name(o)
		addNS(ns)
		inv.secretsByNS[ns] = append(inv.secretsByNS[ns], nm)
	}
	for _, o := range c.Get("", "pods") {
		ns, nm := namespace(o), name(o)
		addNS(ns)
		inv.podsByNS[ns] = append(inv.podsByNS[ns], nm)
	}
	return inv
}
