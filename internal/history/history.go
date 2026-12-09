// Package history manages persistent JSON scan snapshots and computes
// structured diffs between baseline and current scan states.
package history

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/tejassroot/netscope/internal/model"
	"github.com/tejassroot/netscope/internal/nmap"
	"github.com/tejassroot/netscope/internal/oui"
)

var validScanIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// Entry summarizes a stored scan snapshot on disk.
type Entry struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Mode      string    `json:"mode"`
	Profile   string    `json:"profile"`
	Targets   []string  `json:"targets"`
	HostsUp   int       `json:"hosts_up"`
	OpenPorts int       `json:"open_ports"`
	Path      string    `json:"path"`
}

// Store persists and queries ScanResult JSON files in Dir.
type Store struct {
	Dir string
}

// NewStore creates a Store backed by dir.
func NewStore(dir string) *Store {
	return &Store{Dir: dir}
}

// GenerateID builds a sortable timestamped scan ID with a target slug and short random suffix.
func GenerateID(targets []string, now time.Time) string {
	slug := "scan"
	if len(targets) > 0 {
		slug = sanitizeSlug(targets[0])
		if len(targets) > 1 {
			slug += fmt.Sprintf("_%d", len(targets))
		}
	}
	var rnd [2]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf("%s_%s_%s", now.UTC().Format("20060102T150405Z"), slug, hex.EncodeToString(rnd[:]))
}

// Save writes res to disk atomically and returns the snapshot path.
func (s *Store) Save(res *model.ScanResult) (string, error) {
	if res == nil {
		return "", errors.New("cannot save nil scan result")
	}
	if err := os.MkdirAll(s.Dir, 0o750); err != nil {
		return "", fmt.Errorf("create history dir %q: %w", s.Dir, err)
	}
	if res.CreatedAt.IsZero() {
		res.CreatedAt = time.Now().UTC()
	}
	if res.ID == "" {
		res.ID = GenerateID(res.Targets, res.CreatedAt)
	}
	if err := validateScanID(res.ID); err != nil {
		return "", err
	}
	res.Normalize()

	data, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal scan result: %w", err)
	}

	baseDir := filepath.Clean(s.Dir)
	finalPath := filepath.Clean(filepath.Join(baseDir, res.ID+".json"))
	rel, err := filepath.Rel(baseDir, finalPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("invalid snapshot path for scan ID %q", res.ID)
	}
	tmpPath := finalPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return "", fmt.Errorf("write snapshot temp file: %w", err)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("commit snapshot file: %w", err)
	}
	return finalPath, nil
}

// List returns all valid snapshots in Dir sorted newest-first.
func (s *Store) List() ([]Entry, error) {
	items, err := os.ReadDir(s.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read history dir %q: %w", s.Dir, err)
	}

	var entries []Entry
	for _, it := range items {
		if it.IsDir() || !strings.HasSuffix(it.Name(), ".json") {
			continue
		}
		full := filepath.Join(s.Dir, it.Name())
		res, err := loadJSONFile(full)
		if err != nil {
			continue
		}
		id := res.ID
		if id == "" {
			id = strings.TrimSuffix(it.Name(), ".json")
		}
		entries = append(entries, Entry{
			ID:        id,
			CreatedAt: res.CreatedAt,
			Mode:      res.Mode,
			Profile:   res.Profile,
			Targets:   res.Targets,
			HostsUp:   res.Summary.HostsUp,
			OpenPorts: res.Summary.OpenPorts,
			Path:      full,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].CreatedAt.Equal(entries[j].CreatedAt) {
			return entries[i].CreatedAt.After(entries[j].CreatedAt)
		}
		return entries[i].ID > entries[j].ID
	})
	return entries, nil
}

// Load loads a ScanResult from a file path (JSON or Nmap XML), "latest", or a scan ID / unique prefix.
func (s *Store) Load(idOrPath string, ouiDB *oui.DB) (*model.ScanResult, error) {
	ref := strings.TrimSpace(idOrPath)
	if ref == "" {
		return nil, errors.New("empty scan reference")
	}

	if strings.EqualFold(ref, "latest") {
		entries, err := s.List()
		if err != nil {
			return nil, err
		}
		if len(entries) == 0 {
			return nil, errors.New("no saved scans in history")
		}
		return loadJSONFile(entries[0].Path)
	}

	// Direct file path check first.
	if info, err := os.Stat(ref); err == nil && !info.IsDir() {
		return loadAnyFile(ref, ouiDB)
	}

	entries, err := s.List()
	if err != nil {
		return nil, err
	}
	var prefixMatches []Entry
	for _, e := range entries {
		if e.ID == ref {
			return loadJSONFile(e.Path)
		}
		if strings.HasPrefix(e.ID, ref) {
			prefixMatches = append(prefixMatches, e)
		}
	}
	if len(prefixMatches) == 1 {
		return loadJSONFile(prefixMatches[0].Path)
	}
	if len(prefixMatches) > 1 {
		return nil, fmt.Errorf("ambiguous scan ID prefix %q (%d matches)", ref, len(prefixMatches))
	}
	return nil, fmt.Errorf("scan snapshot or file %q not found", ref)
}

// FindLatestForTargets finds the most recent saved snapshot matching targets
// (ignoring excludeID), or falls back to the most recent snapshot if none match targets.
func (s *Store) FindLatestForTargets(targets []string, excludeID string) (*Entry, error) {
	entries, err := s.List()
	if err != nil {
		return nil, err
	}
	wantKey := canonicalTargetsKey(targets)
	var fallback *Entry
	for i := range entries {
		if entries[i].ID == excludeID {
			continue
		}
		if fallback == nil {
			fallback = &entries[i]
		}
		if canonicalTargetsKey(entries[i].Targets) == wantKey {
			return &entries[i], nil
		}
	}
	if fallback != nil {
		return fallback, nil
	}
	return nil, nil
}

// Delete removes a snapshot matching id (or unique prefix) from Dir.
func (s *Store) Delete(id string) (string, error) {
	entries, err := s.List()
	if err != nil {
		return "", err
	}
	var matches []Entry
	for _, e := range entries {
		if e.ID == id {
			if err := os.Remove(e.Path); err != nil {
				return "", err
			}
			return e.ID, nil
		}
		if strings.HasPrefix(e.ID, id) {
			matches = append(matches, e)
		}
	}
	if len(matches) == 1 {
		if err := os.Remove(matches[0].Path); err != nil {
			return "", err
		}
		return matches[0].ID, nil
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("ambiguous scan ID prefix %q (%d matches)", id, len(matches))
	}
	return "", fmt.Errorf("scan ID %q not found", id)
}

// Diff compares baseline and current scans and summarizes host, port, OS, and TLS deltas.
func Diff(baseline, current *model.ScanResult) *model.ScanDiff {
	diff := &model.ScanDiff{
		BaselineID:   baseline.ID,
		CurrentID:    current.ID,
		BaselineTime: baseline.CreatedAt,
		CurrentTime:  current.CreatedAt,
		Targets:      current.Targets,
	}

	baseHosts := make(map[string]model.Host, len(baseline.Hosts))
	currHosts := make(map[string]model.Host, len(current.Hosts))
	for _, h := range baseline.Hosts {
		baseHosts[h.IP] = h
	}
	for _, h := range current.Hosts {
		currHosts[h.IP] = h
	}

	for _, ch := range current.Hosts {
		bh, existed := baseHosts[ch.IP]
		if !existed {
			if ch.Status == "down" {
				continue
			}
			diff.AddedHosts = append(diff.AddedHosts, ch)
			diff.Summary.AddedHosts++
			for _, p := range ch.Ports {
				if p.State == "open" {
					diff.Summary.NewOpenPorts++
				}
			}
			continue
		}

		// Host status transition down -> up or up -> down.
		if bh.Status == "down" && ch.Status == "up" {
			diff.AddedHosts = append(diff.AddedHosts, ch)
			diff.Summary.AddedHosts++
			diff.Summary.NewOpenPorts += countOpenPorts(ch.Ports)
			continue
		}
		if bh.Status == "up" && ch.Status == "down" {
			diff.RemovedHosts = append(diff.RemovedHosts, bh)
			diff.Summary.RemovedHosts++
			diff.Summary.ClosedPorts += countOpenPorts(bh.Ports)
			continue
		}

		hd := diffHost(bh, ch)
		if !isHostDiffEmpty(hd) {
			diff.ModifiedHosts = append(diff.ModifiedHosts, hd)
			diff.Summary.ModifiedHosts++
			for _, ap := range hd.AddedPorts {
				if ap.State == "open" {
					diff.Summary.NewOpenPorts++
				}
			}
			for _, rp := range hd.RemovedPorts {
				if rp.State == "open" {
					diff.Summary.ClosedPorts++
				}
			}
			for _, cp := range hd.ChangedPorts {
				if cp.OldState != "open" && cp.NewState == "open" {
					diff.Summary.NewOpenPorts++
				} else if cp.OldState == "open" && cp.NewState != "open" {
					diff.Summary.ClosedPorts++
				} else {
					diff.Summary.ChangedServices++
				}
			}
			if hd.TLSChanged {
				diff.Summary.TLSChanges += len(hd.TLSNotes)
			}
		}
	}

	for _, bh := range baseline.Hosts {
		if _, exists := currHosts[bh.IP]; !exists {
			if bh.Status == "down" {
				continue
			}
			diff.RemovedHosts = append(diff.RemovedHosts, bh)
			diff.Summary.RemovedHosts++
			for _, p := range bh.Ports {
				if p.State == "open" {
					diff.Summary.ClosedPorts++
				}
			}
		}
	}

	return diff
}

func diffHost(oldH, newH model.Host) model.HostDiff {
	hd := model.HostDiff{
		IP: newH.IP,
	}
	for _, hn := range newH.Hostnames {
		hd.Hostnames = append(hd.Hostnames, hn.Name)
	}

	oldPorts := make(map[string]model.Port, len(oldH.Ports))
	newPorts := make(map[string]model.Port, len(newH.Ports))
	for _, p := range oldH.Ports {
		oldPorts[portKey(p)] = p
	}
	for _, p := range newH.Ports {
		newPorts[portKey(p)] = p
	}

	for k, np := range newPorts {
		op, ok := oldPorts[k]
		if !ok {
			if np.State == "open" {
				hd.AddedPorts = append(hd.AddedPorts, np)
			}
			continue
		}
		if op.State != np.State || op.Service != np.Service || op.Product != np.Product || op.Version != np.Version {
			hd.ChangedPorts = append(hd.ChangedPorts, model.PortDiff{
				Port:       np.Number,
				Protocol:   np.Protocol,
				OldState:   op.State,
				NewState:   np.State,
				OldService: op.Service,
				NewService: np.Service,
				OldProduct: op.Product,
				NewProduct: np.Product,
				OldVersion: op.Version,
				NewVersion: np.Version,
			})
		}
	}

	for k, op := range oldPorts {
		if _, ok := newPorts[k]; !ok && op.State == "open" {
			hd.RemovedPorts = append(hd.RemovedPorts, op)
		}
	}

	if oldH.OS != newH.OS && (oldH.OS != "" || newH.OS != "") {
		hd.OSChanged = true
		hd.OldOS = oldH.OS
		hd.NewOS = newH.OS
	}

	hd.TLSNotes = diffTLS(oldH.TLS, newH.TLS)
	hd.TLSChanged = len(hd.TLSNotes) > 0

	sort.Slice(hd.AddedPorts, func(i, j int) bool { return hd.AddedPorts[i].Number < hd.AddedPorts[j].Number })
	sort.Slice(hd.RemovedPorts, func(i, j int) bool { return hd.RemovedPorts[i].Number < hd.RemovedPorts[j].Number })
	sort.Slice(hd.ChangedPorts, func(i, j int) bool { return hd.ChangedPorts[i].Port < hd.ChangedPorts[j].Port })
	return hd
}

func diffTLS(oldTLS, newTLS []model.TLSInfo) []string {
	oldMap := make(map[uint16]model.TLSInfo, len(oldTLS))
	newMap := make(map[uint16]model.TLSInfo, len(newTLS))
	for _, t := range oldTLS {
		if t.Error == "" {
			oldMap[t.Port] = t
		}
	}
	for _, t := range newTLS {
		if t.Error == "" {
			newMap[t.Port] = t
		}
	}

	var notes []string
	for port, nt := range newMap {
		ot, ok := oldMap[port]
		if !ok {
			notes = append(notes, fmt.Sprintf("port %d: TLS enabled (%s)", port, nt.Version))
			continue
		}
		if ot.FingerprintSHA256 != nt.FingerprintSHA256 {
			notes = append(notes, fmt.Sprintf("port %d: certificate fingerprint changed", port))
		}
		if ot.Version != nt.Version {
			notes = append(notes, fmt.Sprintf("port %d: TLS version %s -> %s", port, ot.Version, nt.Version))
		}
		if strings.Join(ot.Issues, "|") != strings.Join(nt.Issues, "|") {
			notes = append(notes, fmt.Sprintf("port %d: TLS issues changed (%d -> %d)", port, len(ot.Issues), len(nt.Issues)))
		}
	}
	for port := range oldMap {
		if _, ok := newMap[port]; !ok {
			notes = append(notes, fmt.Sprintf("port %d: TLS no longer present", port))
		}
	}
	sort.Strings(notes)
	return notes
}

func isHostDiffEmpty(hd model.HostDiff) bool {
	return len(hd.AddedPorts) == 0 &&
		len(hd.RemovedPorts) == 0 &&
		len(hd.ChangedPorts) == 0 &&
		!hd.OSChanged &&
		!hd.TLSChanged
}

func portKey(p model.Port) string {
	return fmt.Sprintf("%d/%s", p.Number, strings.ToLower(p.Protocol))
}

func loadAnyFile(path string, ouiDB *oui.DB) (*model.ScanResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read file %q: %w", path, err)
	}
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "<") {
		res, err := nmap.ParseXML(strings.NewReader(trimmed), ouiDB)
		if err != nil {
			return nil, err
		}
		if res.ID == "" {
			res.ID = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		}
		return res, nil
	}
	var res model.ScanResult
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, fmt.Errorf("parse JSON scan %q: %w", path, err)
	}
	res.Normalize()
	return &res, nil
}

func loadJSONFile(path string) (*model.ScanResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var res model.ScanResult
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, err
	}
	res.Normalize()
	return &res, nil
}

func canonicalTargetsKey(targets []string) string {
	cp := append([]string(nil), targets...)
	sort.Strings(cp)
	return strings.Join(cp, ",")
}

func sanitizeSlug(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 24; i++ {
		c := s[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'):
			b.WriteByte(c)
		case c == '.' || c == '-' || c == '_':
			b.WriteByte(c)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "target"
	}
	return b.String()
}

func validateScanID(id string) error {
	if id == "" || id == "." || id == ".." || strings.Contains(id, "..") || !validScanIDRe.MatchString(id) {
		return fmt.Errorf("invalid scan ID %q", id)
	}
	return nil
}

func countOpenPorts(ports []model.Port) int {
	n := 0
	for _, p := range ports {
		if p.State == "open" {
			n++
		}
	}
	return n
}
