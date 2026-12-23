package traffic

import (
	"context"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"ikev2/manager/internal/store"
	"ikev2/manager/internal/vpn"
)

const (
	defaultSampleInterval = 30 * time.Second
	defaultFlushInterval  = 2 * time.Minute
)

type Point struct {
	Label    string `json:"label"`
	Upload   uint64 `json:"upload"`
	Download uint64 `json:"download"`
}

type AccountSummary struct {
	Name     string `json:"name"`
	Upload   uint64 `json:"upload"`
	Download uint64 `json:"download"`
	Total    uint64 `json:"total"`
	Online   bool   `json:"online"`
}

type Report struct {
	Range          string           `json:"range"`
	Account        string           `json:"account"`
	TotalUpload    uint64           `json:"total_upload"`
	TotalDownload  uint64           `json:"total_download"`
	Average        uint64           `json:"average"`
	PeakLabel      string           `json:"peak_label"`
	PeakTotal      uint64           `json:"peak_total"`
	ActiveAccounts int              `json:"active_accounts"`
	TotalAccounts  int              `json:"total_accounts"`
	TopAccount     string           `json:"top_account"`
	Series         []Point          `json:"series"`
	Accounts       []AccountSummary `json:"accounts"`
}

type dayKey struct {
	account string
	day     string
}

type Tracker struct {
	store          *store.Store
	gateway        vpn.Gateway
	sampleInterval time.Duration
	flushInterval  time.Duration
	now            func() time.Time

	mu      sync.Mutex
	last    map[string]vpn.Traffic
	pending map[dayKey]vpn.Traffic
	names   map[string]string
	online  map[string]bool

	cancel context.CancelFunc
	done   chan struct{}
}

func New(db *store.Store, gateway vpn.Gateway) *Tracker {
	return &Tracker{
		store:          db,
		gateway:        gateway,
		sampleInterval: defaultSampleInterval,
		flushInterval:  defaultFlushInterval,
		now:            time.Now,
		last:           make(map[string]vpn.Traffic),
		pending:        make(map[dayKey]vpn.Traffic),
		names:          make(map[string]string),
		online:         make(map[string]bool),
	}
}

func (t *Tracker) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	t.cancel = cancel
	t.done = make(chan struct{})
	go t.loop(ctx)
}

func (t *Tracker) Close(ctx context.Context) error {
	if t.cancel != nil {
		t.cancel()
		<-t.done
	}
	sampleCtx, sampleCancel := context.WithTimeout(ctx, 2*time.Second)
	_ = t.Sample(sampleCtx)
	sampleCancel()
	return t.Flush(ctx)
}

func (t *Tracker) loop(ctx context.Context) {
	defer close(t.done)
	sampleTicker := time.NewTicker(t.sampleInterval)
	flushTicker := time.NewTicker(t.flushInterval)
	defer sampleTicker.Stop()
	defer flushTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-sampleTicker.C:
			sCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
			if err := t.Sample(sCtx); err != nil && ctx.Err() == nil {
				log.Printf("采集流量失败: %v", err)
			}
			cancel()
		case <-flushTicker.C:
			fCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			if err := t.Flush(fCtx); err != nil && ctx.Err() == nil {
				log.Printf("写入流量统计失败: %v", err)
			}
			cancel()
		}
	}
}

func (t *Tracker) Sample(ctx context.Context) error {
	sessions, err := t.gateway.Sessions(ctx, true)
	if err != nil {
		return err
	}
	day := t.now().Format("2006-01-02")

	t.mu.Lock()
	defer t.mu.Unlock()

	seen := make(map[string]struct{})
	online := make(map[string]bool)
	for _, session := range sessions {
		lower := strings.ToLower(session.Account)
		if lower == "" {
			continue
		}
		online[lower] = true
		if _, ok := t.names[lower]; !ok {
			t.names[lower] = session.Account
		}
		for childID, counter := range session.Traffic {
			key := session.Protocol + ":" + session.ID + ":" + childID
			seen[key] = struct{}{}
			prev, ok := t.last[key]
			var dUp, dDown uint64
			if !ok {
				dUp, dDown = counter.Upload, counter.Download
			} else {
				if counter.Upload >= prev.Upload {
					dUp = counter.Upload - prev.Upload
				} else {
					dUp = counter.Upload
				}
				if counter.Download >= prev.Download {
					dDown = counter.Download - prev.Download
				} else {
					dDown = counter.Download
				}
			}
			t.last[key] = counter
			if dUp > 0 || dDown > 0 {
				dk := dayKey{account: lower, day: day}
				acc := t.pending[dk]
				acc.Upload += dUp
				acc.Download += dDown
				t.pending[dk] = acc
			}
		}
	}
	for key := range t.last {
		if _, ok := seen[key]; !ok {
			delete(t.last, key)
		}
	}
	t.online = online
	return nil
}

func (t *Tracker) Flush(ctx context.Context) error {
	t.mu.Lock()
	if len(t.pending) == 0 {
		t.mu.Unlock()
		return nil
	}
	batch := t.pending
	t.pending = make(map[dayKey]vpn.Traffic)
	entries := make([]store.TrafficDay, 0, len(batch))
	for dk, v := range batch {
		name := t.names[dk.account]
		if name == "" {
			name = dk.account
		}
		entries = append(entries, store.TrafficDay{
			Account:  name,
			Day:      dk.day,
			Upload:   v.Upload,
			Download: v.Download,
		})
	}
	t.mu.Unlock()

	if err := t.store.AddTrafficDaily(ctx, entries); err != nil {
		// Put unflushed deltas back so transient DB failures never drop data.
		t.mu.Lock()
		for dk, v := range batch {
			acc := t.pending[dk]
			acc.Upload += v.Upload
			acc.Download += v.Download
			t.pending[dk] = acc
		}
		t.mu.Unlock()
		return err
	}
	return nil
}

func (t *Tracker) Report(ctx context.Context, rangeName, accountFilter string) (Report, error) {
	switch rangeName {
	case "today", "7d", "month", "all":
	default:
		rangeName = "month"
	}

	sampleCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	_ = t.Sample(sampleCtx)
	cancel()

	now := t.now()
	today := now.Format("2006-01-02")
	var fromDay, toDay string
	switch rangeName {
	case "today":
		fromDay, toDay = today, today
	case "7d":
		fromDay, toDay = now.AddDate(0, 0, -6).Format("2006-01-02"), today
	case "month":
		fromDay = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location()).Format("2006-01-02")
		toDay = today
	case "all":
		fromDay, toDay = "", ""
	}

	rows, err := t.store.TrafficDaily(ctx, fromDay, toDay)
	if err != nil {
		return Report{}, err
	}
	configured, err := t.store.Accounts(ctx)
	if err != nil {
		return Report{}, err
	}

	merged := make(map[dayKey]vpn.Traffic, len(rows))
	displayName := make(map[string]string, len(configured))
	for _, acc := range configured {
		displayName[strings.ToLower(acc.Name)] = acc.Name
	}
	for _, row := range rows {
		lower := strings.ToLower(row.Account)
		if _, ok := displayName[lower]; !ok {
			displayName[lower] = row.Account
		}
		dk := dayKey{account: lower, day: row.Day}
		acc := merged[dk]
		acc.Upload += row.Upload
		acc.Download += row.Download
		merged[dk] = acc
	}

	t.mu.Lock()
	online := make(map[string]bool, len(t.online))
	for k, v := range t.online {
		online[k] = v
	}
	for dk, v := range t.pending {
		if fromDay != "" && (dk.day < fromDay || dk.day > toDay) {
			continue
		}
		if _, ok := displayName[dk.account]; !ok {
			if name := t.names[dk.account]; name != "" {
				displayName[dk.account] = name
			} else {
				displayName[dk.account] = dk.account
			}
		}
		acc := merged[dk]
		acc.Upload += v.Upload
		acc.Download += v.Download
		merged[dk] = acc
	}
	t.mu.Unlock()

	filterLower := strings.ToLower(strings.TrimSpace(accountFilter))
	if filterLower != "" {
		if name, ok := displayName[filterLower]; ok {
			accountFilter = name
		}
	} else {
		accountFilter = ""
	}

	accTotals := make(map[string]vpn.Traffic, len(displayName))
	for lower := range displayName {
		accTotals[lower] = vpn.Traffic{}
	}
	dayTotals := make(map[string]vpn.Traffic)
	for dk, v := range merged {
		acc := accTotals[dk.account]
		acc.Upload += v.Upload
		acc.Download += v.Download
		accTotals[dk.account] = acc

		if filterLower == "" || dk.account == filterLower {
			dt := dayTotals[dk.day]
			dt.Upload += v.Upload
			dt.Download += v.Download
			dayTotals[dk.day] = dt
		}
	}

	accountsList := make([]AccountSummary, 0, len(accTotals))
	activeCount := 0
	for lower, v := range accTotals {
		total := v.Upload + v.Download
		if total > 0 {
			activeCount++
		}
		accountsList = append(accountsList, AccountSummary{
			Name:     displayName[lower],
			Upload:   v.Upload,
			Download: v.Download,
			Total:    total,
			Online:   online[lower],
		})
	}
	sort.Slice(accountsList, func(i, j int) bool {
		if accountsList[i].Total != accountsList[j].Total {
			return accountsList[i].Total > accountsList[j].Total
		}
		return strings.ToLower(accountsList[i].Name) < strings.ToLower(accountsList[j].Name)
	})

	series := buildSeries(rangeName, now, dayTotals)

	var totalUp, totalDown, peakTotal uint64
	peakLabel := ""
	for _, pt := range series {
		totalUp += pt.Upload
		totalDown += pt.Download
		if ptTotal := pt.Upload + pt.Download; ptTotal > peakTotal {
			peakTotal = ptTotal
			peakLabel = pt.Label
		}
	}
	var avg uint64
	if len(series) > 0 {
		avg = (totalUp + totalDown) / uint64(len(series))
	}
	topAccount := ""
	if len(accountsList) > 0 && accountsList[0].Total > 0 {
		topAccount = accountsList[0].Name
	}

	return Report{
		Range:          rangeName,
		Account:        accountFilter,
		TotalUpload:    totalUp,
		TotalDownload:  totalDown,
		Average:        avg,
		PeakLabel:      peakLabel,
		PeakTotal:      peakTotal,
		ActiveAccounts: activeCount,
		TotalAccounts:  len(accountsList),
		TopAccount:     topAccount,
		Series:         series,
		Accounts:       accountsList,
	}, nil
}

func buildSeries(rangeName string, now time.Time, dayTotals map[string]vpn.Traffic) []Point {
	today := now.Format("2006-01-02")
	switch rangeName {
	case "today":
		v := dayTotals[today]
		return []Point{{Label: "今日", Upload: v.Upload, Download: v.Download}}
	case "7d":
		points := make([]Point, 0, 7)
		for i := 6; i >= 0; i-- {
			d := now.AddDate(0, 0, -i)
			key := d.Format("2006-01-02")
			label := d.Format("01-02")
			if i == 0 {
				label = "今日"
			}
			v := dayTotals[key]
			points = append(points, Point{Label: label, Upload: v.Upload, Download: v.Download})
		}
		return points
	case "month":
		first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
		days := now.Day()
		points := make([]Point, 0, days)
		for i := 0; i < days; i++ {
			d := first.AddDate(0, 0, i)
			key := d.Format("2006-01-02")
			label := d.Format("01-02")
			if key == today {
				label = "今日"
			}
			v := dayTotals[key]
			points = append(points, Point{Label: label, Upload: v.Upload, Download: v.Download})
		}
		return points
	default: // "all"
		if len(dayTotals) == 0 {
			return []Point{{Label: "今日"}}
		}
		days := make([]string, 0, len(dayTotals))
		months := make(map[string]vpn.Traffic)
		for d, v := range dayTotals {
			days = append(days, d)
			if len(d) >= 7 {
				m := d[:7]
				acc := months[m]
				acc.Upload += v.Upload
				acc.Download += v.Download
				months[m] = acc
			}
		}
		sort.Strings(days)
		if len(days) > 31 || len(months) > 1 {
			mKeys := make([]string, 0, len(months))
			for m := range months {
				mKeys = append(mKeys, m)
			}
			sort.Strings(mKeys)
			points := make([]Point, 0, len(mKeys))
			for _, m := range mKeys {
				v := months[m]
				points = append(points, Point{Label: m, Upload: v.Upload, Download: v.Download})
			}
			return points
		}
		points := make([]Point, 0, len(days))
		for _, d := range days {
			label := d
			if d == today {
				label = "今日"
			} else if len(d) == 10 {
				label = d[5:]
			}
			v := dayTotals[d]
			points = append(points, Point{Label: label, Upload: v.Upload, Download: v.Download})
		}
		return points
	}
}
