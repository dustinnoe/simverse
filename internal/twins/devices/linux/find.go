package linux

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type findEntry struct {
	display string
	norm    string
	isDir   bool
	isLink  bool
	size    int
	mode    uint32
	uid     int
	gid     int
	user    string
	group   string
	depth   int
}

type findEvalResult struct {
	matched bool
	pruned  bool
}

type findNode interface {
	eval(e *findEntry) findEvalResult
}

type findConstNode struct{ val bool }

func (n findConstNode) eval(_ *findEntry) findEvalResult { return findEvalResult{matched: n.val} }

type findPruneNode struct{}

func (n findPruneNode) eval(_ *findEntry) findEvalResult {
	return findEvalResult{matched: true, pruned: true}
}

type findNotNode struct{ child findNode }

func (n findNotNode) eval(e *findEntry) findEvalResult {
	r := n.child.eval(e)
	return findEvalResult{matched: !r.matched, pruned: r.pruned}
}

type findAndNode struct{ left, right findNode }

func (n findAndNode) eval(e *findEntry) findEvalResult {
	lr := n.left.eval(e)
	if !lr.matched {
		return findEvalResult{matched: false, pruned: lr.pruned}
	}
	rr := n.right.eval(e)
	return findEvalResult{matched: rr.matched, pruned: lr.pruned || rr.pruned}
}

type findOrNode struct{ left, right findNode }

func (n findOrNode) eval(e *findEntry) findEvalResult {
	lr := n.left.eval(e)
	if lr.matched {
		return lr
	}
	rr := n.right.eval(e)
	return findEvalResult{matched: rr.matched, pruned: lr.pruned || rr.pruned}
}

type findPredNode struct {
	fn func(e *findEntry) bool
}

func (n findPredNode) eval(e *findEntry) findEvalResult {
	return findEvalResult{matched: n.fn(e)}
}

// findGlobMatch matches GNU find shell wildcard patterns where '*' can cross '/'.
func findGlobMatch(pattern, s string, caseInsensitive bool) bool {
	if caseInsensitive {
		pattern = strings.ToLower(pattern)
		s = strings.ToLower(s)
	}
	var b strings.Builder
	b.WriteByte('^')
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch c {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		case '[':
			end := strings.IndexByte(pattern[i+1:], ']')
			if end >= 0 {
				cls := pattern[i : i+2+end]
				if strings.HasPrefix(cls, "[!") {
					cls = "[^" + cls[2:]
				}
				b.WriteString(cls)
				i += end + 1
				continue
			}
			b.WriteString(`\[`)
		case '\\':
			if i+1 < len(pattern) {
				i++
				b.WriteString(regexp.QuoteMeta(string(pattern[i])))
			}
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteByte('$')
	re, err := regexp.Compile(b.String())
	if err != nil {
		return pattern == s
	}
	return re.MatchString(s)
}

func findFSTypeFor(norm string) string {
	switch {
	case norm == "/proc" || strings.HasPrefix(norm, "/proc/"):
		return "proc"
	case norm == "/sys" || strings.HasPrefix(norm, "/sys/"):
		return "sysfs"
	case norm == "/dev" || strings.HasPrefix(norm, "/dev/"):
		return "devtmpfs"
	case norm == "/run" || strings.HasPrefix(norm, "/run/") || norm == "/tmp" || strings.HasPrefix(norm, "/tmp/"):
		return "tmpfs"
	default:
		return "ext4"
	}
}

func matchFindPerm(mode uint32, spec string) bool {
	prefix := byte(0)
	if strings.HasPrefix(spec, "-") || strings.HasPrefix(spec, "/") {
		prefix = spec[0]
		spec = spec[1:]
	}

	var want uint32
	if parsed, err := strconv.ParseUint(spec, 8, 32); err == nil {
		want = uint32(parsed)
	} else {
		// Parse simple symbolic modes like o+w, g+w, u+s, a+x.
		for _, clause := range strings.Split(spec, ",") {
			who := "a"
			idx := strings.IndexAny(clause, "+-=")
			if idx < 0 {
				continue
			}
			if idx > 0 {
				who = clause[:idx]
			}
			op := clause[idx]
			if op == '-' {
				continue
			}
			perms := clause[idx+1:]
			var bits uint32
			for _, p := range perms {
				switch p {
				case 'r':
					if strings.ContainsAny(who, "au") {
						bits |= 0400
					}
					if strings.ContainsAny(who, "ag") {
						bits |= 0040
					}
					if strings.ContainsAny(who, "ao") {
						bits |= 0004
					}
				case 'w':
					if strings.ContainsAny(who, "au") {
						bits |= 0200
					}
					if strings.ContainsAny(who, "ag") {
						bits |= 0020
					}
					if strings.ContainsAny(who, "ao") {
						bits |= 0002
					}
				case 'x':
					if strings.ContainsAny(who, "au") {
						bits |= 0100
					}
					if strings.ContainsAny(who, "ag") {
						bits |= 0010
					}
					if strings.ContainsAny(who, "ao") {
						bits |= 0001
					}
				case 's':
					if strings.ContainsAny(who, "au") {
						bits |= 04000
					}
					if strings.ContainsAny(who, "ag") {
						bits |= 02000
					}
				case 't':
					bits |= 01000
				}
			}
			want |= bits
		}
	}

	switch prefix {
	case '-':
		return (mode & want) == want
	case '/':
		return want == 0 || (mode&want) != 0
	default:
		return (mode & 07777) == want
	}
}

func matchNumericSpec(val int, spec string) bool {
	if strings.HasPrefix(spec, "+") {
		n, err := strconv.Atoi(spec[1:])
		return err == nil && val > n
	}
	if strings.HasPrefix(spec, "-") {
		n, err := strconv.Atoi(spec[1:])
		return err == nil && val < n
	}
	n, err := strconv.Atoi(spec)
	return err == nil && val == n
}

type findParser struct {
	st       *DeviceState
	tokens   []string
	pos      int
	maxDepth int
	minDepth int
	print0   bool
	err      string
}

func (p *findParser) peek() string {
	if p.pos >= len(p.tokens) {
		return ""
	}
	return p.tokens[p.pos]
}

func (p *findParser) next() string {
	if p.pos >= len(p.tokens) {
		return ""
	}
	t := p.tokens[p.pos]
	p.pos++
	return t
}

func (p *findParser) parseOr() findNode {
	left := p.parseAnd()
	if p.err != "" {
		return nil
	}
	for p.pos < len(p.tokens) {
		tok := p.peek()
		if tok == "-o" || tok == "-or" {
			p.next()
			right := p.parseAnd()
			if p.err != "" {
				return nil
			}
			left = findOrNode{left: left, right: right}
		} else {
			break
		}
	}
	return left
}

func (p *findParser) parseAnd() findNode {
	left := p.parseNot()
	if p.err != "" {
		return nil
	}
	for p.pos < len(p.tokens) {
		tok := p.peek()
		if tok == ")" || tok == "-o" || tok == "-or" {
			break
		}
		if tok == "-a" || tok == "-and" {
			p.next()
		}
		right := p.parseNot()
		if p.err != "" {
			return nil
		}
		left = findAndNode{left: left, right: right}
	}
	return left
}

func (p *findParser) parseNot() findNode {
	if p.pos >= len(p.tokens) {
		return findConstNode{val: true}
	}
	tok := p.peek()
	if tok == "!" || tok == "-not" {
		p.next()
		child := p.parseNot()
		if p.err != "" {
			return nil
		}
		return findNotNode{child: child}
	}
	return p.parsePrimary()
}

func (p *findParser) requireArg(pred string) string {
	if p.pos >= len(p.tokens) {
		p.err = fmt.Sprintf("find: missing argument to '%s'\n", pred)
		return ""
	}
	return p.next()
}

func (p *findParser) parsePrimary() findNode {
	if p.pos >= len(p.tokens) {
		return findConstNode{val: true}
	}
	tok := p.next()
	switch tok {
	case "(":
		inner := p.parseOr()
		if p.err != "" {
			return nil
		}
		if p.peek() == ")" {
			p.next()
		}
		return inner

	case "-maxdepth":
		arg := p.requireArg(tok)
		if p.err != "" {
			return nil
		}
		if v, err := strconv.Atoi(arg); err == nil {
			p.maxDepth = v
		}
		return findConstNode{val: true}

	case "-mindepth":
		arg := p.requireArg(tok)
		if p.err != "" {
			return nil
		}
		if v, err := strconv.Atoi(arg); err == nil {
			p.minDepth = v
		}
		return findConstNode{val: true}

	case "-follow", "-xdev", "-mount", "-xautofs", "-noleaf", "-nowarn", "-warn", "-depth", "-d", "-ignore_readdir_race", "-noignore_readdir_race", "-daystart":
		return findConstNode{val: true}

	case "-print":
		return findConstNode{val: true}

	case "-print0":
		p.print0 = true
		return findConstNode{val: true}

	case "-true":
		return findConstNode{val: true}

	case "-false":
		return findConstNode{val: false}

	case "-prune":
		return findPruneNode{}

	case "-name", "-iname":
		pat := p.requireArg(tok)
		if p.err != "" {
			return nil
		}
		ci := tok == "-iname"
		return findPredNode{fn: func(e *findEntry) bool {
			return findGlobMatch(pat, path.Base(e.norm), ci)
		}}

	case "-path", "-ipath", "-wholename", "-iwholename":
		pat := p.requireArg(tok)
		if p.err != "" {
			return nil
		}
		ci := tok == "-ipath" || tok == "-iwholename"
		return findPredNode{fn: func(e *findEntry) bool {
			return findGlobMatch(pat, e.display, ci) || findGlobMatch(pat, e.norm, ci)
		}}

	case "-regex", "-iregex":
		pat := p.requireArg(tok)
		if p.err != "" {
			return nil
		}
		expr := pat
		if tok == "-iregex" {
			expr = "(?i)" + expr
		}
		re, err := regexp.Compile("^(?:" + expr + ")$")
		if err != nil {
			return findConstNode{val: false}
		}
		return findPredNode{fn: func(e *findEntry) bool {
			return re.MatchString(e.display) || re.MatchString(e.norm)
		}}

	case "-type":
		typ := p.requireArg(tok)
		if p.err != "" {
			return nil
		}
		return findPredNode{fn: func(e *findEntry) bool {
			switch typ {
			case "f":
				return !e.isDir && !e.isLink
			case "d":
				return e.isDir
			case "l":
				return e.isLink
			default:
				return false
			}
		}}

	case "-fstype":
		want := p.requireArg(tok)
		if p.err != "" {
			return nil
		}
		return findPredNode{fn: func(e *findEntry) bool {
			if p.st != nil {
				return p.st.fsTypeForPath(e.norm) == want
			}
			return findFSTypeFor(e.norm) == want
		}}

	case "-perm":
		spec := p.requireArg(tok)
		if p.err != "" {
			return nil
		}
		return findPredNode{fn: func(e *findEntry) bool {
			return matchFindPerm(e.mode, spec)
		}}

	case "-uid":
		spec := p.requireArg(tok)
		if p.err != "" {
			return nil
		}
		return findPredNode{fn: func(e *findEntry) bool {
			return matchNumericSpec(e.uid, spec)
		}}

	case "-gid":
		spec := p.requireArg(tok)
		if p.err != "" {
			return nil
		}
		return findPredNode{fn: func(e *findEntry) bool {
			return matchNumericSpec(e.gid, spec)
		}}

	case "-user":
		want := p.requireArg(tok)
		if p.err != "" {
			return nil
		}
		return findPredNode{fn: func(e *findEntry) bool {
			return e.user == want || strconv.Itoa(e.uid) == want
		}}

	case "-group":
		want := p.requireArg(tok)
		if p.err != "" {
			return nil
		}
		return findPredNode{fn: func(e *findEntry) bool {
			return e.group == want || strconv.Itoa(e.gid) == want
		}}

	case "-mtime", "-ctime", "-atime", "-mmin", "-cmin", "-amin":
		spec := p.requireArg(tok)
		if p.err != "" {
			return nil
		}
		return findPredNode{fn: func(_ *findEntry) bool {
			return matchNumericSpec(1, spec)
		}}

	case "-size":
		_ = p.requireArg(tok)
		if p.err != "" {
			return nil
		}
		return findConstNode{val: true}

	case "-empty":
		return findPredNode{fn: func(e *findEntry) bool {
			return !e.isDir && e.size == 0
		}}

	case "-readable":
		return findConstNode{val: true}

	case "-writable":
		return findPredNode{fn: func(e *findEntry) bool {
			return (e.mode & 0222) != 0
		}}

	case "-executable":
		return findPredNode{fn: func(e *findEntry) bool {
			return (e.mode & 0111) != 0
		}}

	default:
		p.err = fmt.Sprintf("find: unknown predicate '%s'\n", tok)
		return nil
	}
}

func fileModeFor(norm string, isDir bool) uint32 {
	if isDir {
		if norm == "/tmp" {
			return 01777
		}
		if norm == "/root" {
			return 0700
		}
		return 0755
	}
	if norm == "/etc/shadow" {
		return 0640
	}
	if strings.HasSuffix(norm, ".sh") || strings.HasPrefix(norm, "/bin/") || strings.HasPrefix(norm, "/usr/bin/") || strings.HasPrefix(norm, "/sbin/") || strings.HasPrefix(norm, "/usr/sbin/") {
		return 0755
	}
	return 0644
}

func execFind(st *DeviceState, cwd string, rest []string) (string, string, uint32, bool) {
	// Parse leading symlink flags (-L, -P, -H) and start paths before the first predicate.
	i := 0
	for i < len(rest) && (rest[i] == "-L" || rest[i] == "-P" || rest[i] == "-H") {
		i++
	}
	var startPaths []string
	for i < len(rest) {
		a := rest[i]
		if a == "!" || a == "(" || a == ")" || strings.HasPrefix(a, "-") {
			break
		}
		startPaths = append(startPaths, a)
		i++
	}
	if len(startPaths) == 0 {
		startPaths = []string{"."}
	}

	parser := &findParser{
		st:       st,
		tokens:   rest[i:],
		maxDepth: -1,
		minDepth: 0,
	}
	var expr findNode = findConstNode{val: true}
	if len(parser.tokens) > 0 {
		expr = parser.parseOr()
		if parser.err != "" {
			return "", parser.err, 1, false
		}
	}

	// Build a virtual directory tree map: parentDir -> sorted child names (with metadata).
	allFiles := st.allFiles()
	for _, p := range st.Packages {
		files := p.Files
		if len(files) == 0 {
			files = defaultPackageFiles(p.Name)
		}
		for _, f := range files {
			norm := NormalizePath("/", f)
			if _, exists := allFiles[norm]; !exists {
				allFiles[norm] = defaultPackageBinaryStub(p)
			}
		}
	}
	dirs := map[string]bool{
		"/": true, "/bin": true, "/dev": true, "/etc": true, "/etc/init.d": true,
		"/etc/selinux": true, "/etc/ssh": true, "/home": true, "/proc": true, "/proc/sys": true,
		"/proc/sys/kernel": true, "/root": true, "/run": true, "/sbin": true, "/sys": true,
		"/sys/devices": true, "/sys/devices/virtual": true, "/sys/devices/virtual/dmi": true,
		"/sys/devices/virtual/dmi/id": true, "/tmp": true, "/usr": true, "/usr/bin": true,
		"/usr/lib": true, "/usr/local": true, "/usr/local/bin": true, "/usr/local/sbin": true,
		"/usr/sbin": true, "/var": true, "/var/lib": true, "/var/log": true,
	}
	if st.OS.PkgManager == "dpkg" {
		dirs["/var/lib/dpkg"] = true
	}
	if hw := st.effectiveHardware(); hw.UEFI != nil && *hw.UEFI {
		dirs["/sys/firmware"] = true
		dirs["/sys/firmware/efi"] = true
		dirs["/sys/firmware/efi/efivars"] = true
	}
	for _, m := range st.effectiveMounts() {
		dirs[NormalizePath("/", m.Mountpoint)] = true
	}
	for _, u := range st.Users {
		home := u.Home
		if home == "" {
			if u.Username == "root" {
				home = "/root"
			} else {
				home = "/home/" + u.Username
			}
		}
		dirs[NormalizePath("/", home)] = true
		if len(u.AuthorizedKeys) > 0 {
			dirs[NormalizePath("/", path.Join(home, ".ssh"))] = true
		}
	}
	for fp := range allFiles {
		d := path.Dir(fp)
		for {
			dirs[d] = true
			if d == "/" || d == "." {
				break
			}
			d = path.Dir(d)
		}
	}

	children := make(map[string][]string)
	seenChild := make(map[string]map[string]bool)
	addChild := func(parent, child string) {
		if parent == child {
			return
		}
		if seenChild[parent] == nil {
			seenChild[parent] = make(map[string]bool)
		}
		if !seenChild[parent][child] {
			seenChild[parent][child] = true
			children[parent] = append(children[parent], child)
		}
	}
	for d := range dirs {
		if d != "/" {
			addChild(path.Dir(d), d)
		}
	}
	for fp := range allFiles {
		addChild(path.Dir(fp), fp)
	}
	for k := range children {
		sort.Strings(children[k])
	}

	var results []string
	var errOut strings.Builder
	var code uint32
	gids := st.groupIDs()

	makeEntry := func(display, norm string, depth int) findEntry {
		isDir := dirs[norm]
		_, isLink := st.readSymlink(norm)
		size := 4096
		if !isDir {
			if c, ok := allFiles[norm]; ok {
				size = len(c)
			} else if c, ok := st.readFile(norm); ok {
				size = len(c)
			}
		}
		meta := st.fileMetaFor(norm, isDir)
		uid := 0
		if u, _ := st.findUser(meta.Owner); u != nil {
			uid = u.UID
		}
		gid := gids[meta.Group]
		return findEntry{
			display: display,
			norm:    norm,
			isDir:   isDir,
			isLink:  isLink,
			size:    size,
			mode:    meta.Mode,
			uid:     uid,
			gid:     gid,
			user:    meta.Owner,
			group:   meta.Group,
			depth:   depth,
		}
	}

	joinDisplay := func(parentDisplay, childBase string) string {
		if parentDisplay == "/" {
			return "/" + childBase
		}
		if strings.HasSuffix(parentDisplay, "/") {
			return parentDisplay + childBase
		}
		return parentDisplay + "/" + childBase
	}

	var walk func(display, norm string, depth int)
	walk = func(display, norm string, depth int) {
		entry := makeEntry(display, norm, depth)
		res := expr.eval(&entry)
		if depth >= parser.minDepth && res.matched {
			results = append(results, display)
		}
		if res.pruned || !entry.isDir {
			return
		}
		if parser.maxDepth >= 0 && depth >= parser.maxDepth {
			return
		}
		for _, childNorm := range children[norm] {
			walk(joinDisplay(display, path.Base(childNorm)), childNorm, depth+1)
		}
	}

	for _, sp := range startPaths {
		norm := NormalizePath(cwd, sp)
		_, isFile := allFiles[norm]
		if !isFile {
			_, isFile = st.readFile(norm)
		}
		if !dirs[norm] && !isFile {
			fmt.Fprintf(&errOut, "find: '%s': No such file or directory\n", sp)
			code = 1
			continue
		}
		walk(sp, norm, 0)
	}

	if len(results) == 0 {
		return "", errOut.String(), code, false
	}
	if parser.print0 {
		return strings.Join(results, "\x00") + "\x00", errOut.String(), code, false
	}
	return strings.Join(results, "\n") + "\n", errOut.String(), code, false
}
