package geocidr

import (
    "bufio"
    "errors"
    "net"
    "net/http"
    "os"
    "strings"
    "sync"
    "time"
)

// listData stores parsed IPs and CIDRs.
type listData struct {
    ipSet  map[string]struct{}
    cidrs  []*net.IPNet
    source string
}

func newListData(source string) listData {
    return listData{ipSet: make(map[string]struct{}), cidrs: nil, source: source}
}

// Blocklist maintains blocklists and whitelist.
type Blocklist struct {
    mu sync.RWMutex

    defaultList listData
    maltrail    listData
    whitelist   listData
}

func NewBlocklist() *Blocklist { return &Blocklist{defaultList: newListData("default"), maltrail: newListData("maltrail"), whitelist: newListData("whitelist")} }

// parseLines parses lines of IPs and CIDRs.
func parseLines(lines []string, ld *listData) {
    for _, raw := range lines {
        line := strings.TrimSpace(raw)
        if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
            continue
        }
        // some lists have annotations after a comma or space
        if idx := strings.IndexAny(line, " ,\t"); idx >= 0 {
            line = strings.TrimSpace(line[:idx])
        }
        if ip := net.ParseIP(line); ip != nil {
            ld.ipSet[ip.String()] = struct{}{}
            continue
        }
        if _, n, err := net.ParseCIDR(line); err == nil {
            ld.cidrs = append(ld.cidrs, n)
            continue
        }
    }
}

func readFileLines(path string) ([]string, error) {
    f, err := os.Open(path)
    if err != nil {
        return nil, err
    }
    defer f.Close()
    var lines []string
    s := bufio.NewScanner(f)
    for s.Scan() {
        lines = append(lines, s.Text())
    }
    if err := s.Err(); err != nil {
        return nil, err
    }
    return lines, nil
}

func fetchURLLines(client *http.Client, url string) ([]string, error) {
    if url == "" {
        return nil, errors.New("empty url")
    }
    req, err := http.NewRequest(http.MethodGet, url, nil)
    if err != nil {
        return nil, err
    }
    resp, err := client.Do(req)
    if err != nil {
        return nil, err
    }
    defer resp.Body.Close()
    if resp.StatusCode < 200 || resp.StatusCode >= 300 {
        return nil, errors.New("unexpected status: " + resp.Status)
    }
    var lines []string
    s := bufio.NewScanner(resp.Body)
    for s.Scan() {
        lines = append(lines, s.Text())
    }
    if err := s.Err(); err != nil {
        return nil, err
    }
    return lines, nil
}

// LoadDefault loads the default blocklist from a local file.
func (b *Blocklist) LoadDefault(path string) error {
    if path == "" {
        return nil
    }
    lines, err := readFileLines(path)
    if err != nil {
        return err
    }
    ld := newListData("default")
    parseLines(lines, &ld)
    b.mu.Lock()
    b.defaultList = ld
    b.mu.Unlock()
    return nil
}

// LoadWhitelist loads the whitelist from a local file.
func (b *Blocklist) LoadWhitelist(path string) error {
    if path == "" {
        return nil
    }
    lines, err := readFileLines(path)
    if err != nil {
        return err
    }
    ld := newListData("whitelist")
    parseLines(lines, &ld)
    b.mu.Lock()
    b.whitelist = ld
    b.mu.Unlock()
    return nil
}

// LoadMaltrail fetches a remote list in Maltrail/ipsum-like format.
func (b *Blocklist) LoadMaltrail(client *http.Client, url string) error {
    if url == "" {
        return nil
    }
    if client == nil {
        client = &http.Client{Timeout: 10 * time.Second}
    }
    lines, err := fetchURLLines(client, url)
    if err != nil {
        return err
    }
    ld := newListData("maltrail")
    parseLines(lines, &ld)
    b.mu.Lock()
    b.maltrail = ld
    b.mu.Unlock()
    return nil
}

func (b *Blocklist) inCIDRs(ip net.IP, cidrs []*net.IPNet) bool {
    for _, n := range cidrs {
        if n.Contains(ip) {
            return true
        }
    }
    return false
}

func (b *Blocklist) inList(ip net.IP, ld listData) bool {
    if ip == nil {
        return false
    }
    if _, ok := ld.ipSet[ip.String()]; ok {
        return true
    }
    return b.inCIDRs(ip, ld.cidrs)
}

// IsWhitelisted reports if IP is in whitelist.
func (b *Blocklist) IsWhitelisted(ip net.IP) bool {
    b.mu.RLock()
    wl := b.whitelist
    b.mu.RUnlock()
    return b.inList(ip, wl)
}

// IsBlocked reports if IP is blocked and by which source.
func (b *Blocklist) IsBlocked(ip net.IP) (bool, string) {
    b.mu.RLock()
    def := b.defaultList
    mal := b.maltrail
    wl := b.whitelist
    b.mu.RUnlock()
    if ip == nil {
        return false, ""
    }
    if b.inList(ip, wl) {
        return false, ""
    }
    if b.inList(ip, def) {
        return true, def.source
    }
    if b.inList(ip, mal) {
        return true, mal.source
    }
    return false, ""
}

// Sizes returns counts for metrics.
func (b *Blocklist) Sizes() (defN, malN, wlN int) {
    b.mu.RLock()
    defer b.mu.RUnlock()
    defN = len(b.defaultList.ipSet) + len(b.defaultList.cidrs)
    malN = len(b.maltrail.ipSet) + len(b.maltrail.cidrs)
    wlN = len(b.whitelist.ipSet) + len(b.whitelist.cidrs)
    return
}

