package seallink

// Rebuilt by replay alongside logHeads. Direct predecessor lookup is constant
// time regardless of lifetime. An optional historical pin uses at most 53
// jumps, because a chain-scoped journal position is a Uint53. Closure writes
// mark known descendants once; routine handovers never walk them.
type logIndexKey struct{ role, id string }
type logIndexNode struct {
	id                                 string
	parent                             *logIndexNode
	children                           []*logIndexNode
	up                                 [53]*logIndexNode
	depth                              uint64
	closed, blocked, invalid, observed bool
}
type logLineageIndex map[logIndexKey]*logIndexNode

func (j *FencedJournal) logIndexNode(role, id string) *logIndexNode {
	if j.logIndex == nil {
		j.logIndex = logLineageIndex{}
	}
	key := logIndexKey{role, id}
	node := j.logIndex[key]
	if node == nil {
		node = &logIndexNode{id: id}
		j.logIndex[key] = node
	}
	return node
}

func (n *logIndexNode) descendsFrom(a *logIndexNode) bool {
	if n == nil || a == nil || n.depth < a.depth {
		return false
	}
	distance := n.depth - a.depth
	for k := 0; distance != 0 && n != nil; k++ {
		if distance&1 != 0 {
			n = n.up[k]
		}
		distance >>= 1
	}
	return n == a
}

func (j *FencedJournal) indexLogHead(id string, body M) {
	role := Str(body["role"])
	n := j.logIndexNode(role, id)
	var parent *logIndexNode
	if pred := Str(body["predecessor_log_id"]); pred != "" {
		parent = j.logIndexNode(role, pred)
	}
	if n.observed && n.parent == parent {
		return
	}
	if n.observed || parent != nil && parent.descendsFrom(n) {
		n.invalid = true
	} else {
		n.parent = parent
		if parent != nil {
			parent.children = append(parent.children, n)
		}
	}
	n.observed = true
	// A sparse seed may load a parent after its children.
	queue := []*logIndexNode{n}
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		curr.blocked = curr.closed
		if p := curr.parent; p != nil {
			curr.invalid = curr.invalid || p.invalid
			curr.blocked = curr.blocked || p.blocked
			curr.depth = p.depth + 1
			curr.up[0] = p
			for i := 1; i < len(curr.up); i++ {
				shorter := curr.up[i-1]
				if shorter == nil {
					break
				}
				curr.up[i] = shorter.up[i-1]
			}
		}
		queue = append(queue, curr.children...)
	}
}

func (j *FencedJournal) indexLogClosure(body M) {
	sub := Obj(body["subject"])
	if body["cause"] != "LOG_COMPROMISED" || sub["subject_kind"] != "log" {
		return
	}
	// Snapshot keys can contain just log_id, which already commits to the role.
	roles := []string{Str(sub["role"])}
	if roles[0] == "" {
		roles = []string{"cred", "release", "notary"}
	}
	for _, role := range roles {
		j.blockLogDescendants(role, Str(sub["log_id"]))
	}
}
func (j *FencedJournal) blockLogDescendants(role, id string) {
	n := j.logIndexNode(role, id)
	n.closed = true
	queue := []*logIndexNode{n}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.blocked {
			continue
		}
		cur.blocked = true
		queue = append(queue, cur.children...)
	}
}
