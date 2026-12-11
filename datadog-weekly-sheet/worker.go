// datadog-weekly-sheet's worker. Docs live in the sibling `.caos-expr` HELP.
//
// Reads Datadog metric queries from the `query` column of a Google Sheet and
// writes, per ISO week column, one aggregated value per query. Secrets, under /secret:
//
//	datadog-api-key, datadog-app-key   sent to the Datadog API host only
//	google-service-account             the service account's JSON key file
//
// THIS PROGRAM MUST STAY CLOSED: its arguments are data, never code (a grant
// covers a job whose arg tree extends the granted image's). Hosts are fixed
// or taken from a short allow-list, the spreadsheet id is validated, and
// redirects are not followed, so no argument can steer a secret elsewhere.
package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"caos/w"
)

const (
	ddAPIKeyFile = "/secret/datadog-api-key"
	ddAppKeyFile = "/secret/datadog-app-key"
	googleKeyFile = "/secret/google-service-account"

	googleTokenURL = "https://oauth2.googleapis.com/token"
	sheetsAPI      = "https://sheets.googleapis.com/v4/spreadsheets/"
	sheetsScope    = "https://www.googleapis.com/auth/spreadsheets"

	maxBody = 8 << 20
)

var (
	weekRE    = regexp.MustCompile(`^(\d{4})-W(\d{2})$`)
	sheetIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{20,}$`)
	sheetURL  = regexp.MustCompile(`^https://docs\.google\.com/spreadsheets/d/([A-Za-z0-9_-]+)`)
	siteRE    = regexp.MustCompile(`^([a-z0-9]+\.)?(datadoghq\.com|datadoghq\.eu|ddog-gov\.com)$`)
	// One metric of a query: `sum:name{scope}`, with its group-by and its
	// .as_count()/.as_rate() when it has them. A rollup goes after all of it.
	termRE = regexp.MustCompile(`[a-z0-9]+:[A-Za-z_][A-Za-z0-9_.]*\{[^}]*\}(?:\s*by\s*\{[^}]*\})?(?:\.as_(?:count|rate)\(\))?`)
)

var client = &http.Client{
	Timeout:       60 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// ---- arguments ------------------------------------------------------------

func arg(name string) (string, bool) {
	path := "/cas/args/" + name
	if _, err := os.Stat(path); err != nil {
		return "", false
	}
	out, err := exec.Command("caos", "get", path).CombinedOutput()
	w.True(err == nil, "caos get %s: %v: %s", path, err, out)
	return strings.TrimSpace(string(w.Check(os.ReadFile(path)))), true
}

func argOr(name, fallback string) string {
	if v, ok := arg(name); ok && v != "" {
		return v
	}
	return fallback
}

func secret(path string) string {
	data, err := os.ReadFile(path)
	w.True(err == nil, "the secret %s is not granted to this tool: push it with a reader on datadog-weekly-sheet (README.md): %v", path, err)
	return strings.TrimRight(string(data), "\r\n")
}

// ---- ISO weeks ------------------------------------------------------------

// weekStart is Monday 00:00 UTC of ISO week `week` of ISO year `year`.
func weekStart(year, week int) (time.Time, error) {
	jan4 := time.Date(year, 1, 4, 0, 0, 0, 0, time.UTC) // always in ISO week 1
	offset := (int(jan4.Weekday()) + 6) % 7              // days since Monday
	start := jan4.AddDate(0, 0, -offset+(week-1)*7)
	y, wk := start.ISOWeek()
	if y != year || wk != week {
		return time.Time{}, fmt.Errorf("%04d-W%02d is not an ISO week", year, week)
	}
	return start, nil
}

func weekLabel(t time.Time) string {
	y, wk := t.ISOWeek()
	return fmt.Sprintf("%04d-W%02d", y, wk)
}

func parseWeek(label string) (time.Time, error) {
	m := weekRE.FindStringSubmatch(label)
	if m == nil {
		return time.Time{}, fmt.Errorf("%q is not a week such as 2026-W49", label)
	}
	y, _ := strconv.Atoi(m[1])
	wk, _ := strconv.Atoi(m[2])
	return weekStart(y, wk)
}

// lastCompleteWeek is the Monday of the most recent week that has ended.
func lastCompleteWeek(now time.Time) time.Time {
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	return today.AddDate(0, 0, -((int(today.Weekday())+6)%7)-7)
}

// ---- aggregation ----------------------------------------------------------

// The week is read as hourly points. Datadog aligns rollup buckets to UNIX
// time, and a week starts on an hour, so it is exactly 168 whole buckets.
const bucket = 3600

// hourly gives every metric of `query` an hourly rollup whose method is the
// row's aggregation, so the week is reduced ONE way: `max` is the highest raw
// sample and `sum` the total, not a reduction of hourly averages. A query
// carries no rollup of its own, since a second one could only disagree.
func hourly(query, how string) (string, error) {
	if strings.Contains(query, ".rollup(") {
		return "", errors.New("remove .rollup(...) from the query: the aggregation sets it")
	}
	method := how
	if how == "last" {
		method = "avg"
	}
	terms := 0
	out := termRE.ReplaceAllStringFunc(query, func(term string) string {
		terms++
		return fmt.Sprintf("%s.rollup(%s, %d)", term, method, bucket)
	})
	if terms == 0 {
		return "", errors.New("no metric such as avg:system.cpu.user{service:caos} in the query")
	}
	return out, nil
}

// aggregate reduces a week's hourly points, each already rolled up by `how`.
func aggregate(points []float64, how string) (float64, error) {
	if len(points) == 0 {
		return 0, errors.New("no data points in the week")
	}
	switch how {
	case "avg":
		sum := 0.0
		for _, p := range points {
			sum += p
		}
		return sum / float64(len(points)), nil
	case "sum":
		sum := 0.0
		for _, p := range points {
			sum += p
		}
		return sum, nil
	case "min", "max":
		best := points[0]
		for _, p := range points {
			if (how == "min" && p < best) || (how == "max" && p > best) {
				best = p
			}
		}
		return best, nil
	case "last":
		return points[len(points)-1], nil
	}
	return 0, fmt.Errorf("aggregation must be avg, sum, min, max or last, not %q", how)
}

// ---- HTTP -----------------------------------------------------------------

// do sends the request, retrying a few times on 429 and 5xx.
func do(req *http.Request, body []byte) ([]byte, int, error) {
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*attempt*3) * time.Second)
		}
		if body != nil {
			req.Body = io.NopCloser(bytes.NewReader(body))
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode == 429 || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("%s: %s", resp.Status, clip(data))
			continue
		}
		return data, resp.StatusCode, nil
	}
	return nil, 0, lastErr
}

func clip(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

// ---- Datadog --------------------------------------------------------------

type datadog struct{ host, apiKey, appKey string }

// weekPoints returns the non-null points of `query` over [start, start+7d).
func (d datadog) weekPoints(query string, start time.Time) ([]float64, error) {
	q := url.Values{}
	q.Set("from", strconv.FormatInt(start.Unix(), 10))
	q.Set("to", strconv.FormatInt(start.AddDate(0, 0, 7).Unix()-1, 10))
	q.Set("query", query)
	req, err := http.NewRequest("GET", "https://api."+d.host+"/api/v1/query?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("DD-API-KEY", d.apiKey)
	req.Header.Set("DD-APPLICATION-KEY", d.appKey)
	req.Header.Set("Accept", "application/json")
	data, status, err := do(req, nil)
	if err != nil {
		return nil, fmt.Errorf("datadog: %v", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("datadog: HTTP %d: %s", status, clip(data))
	}
	var r struct {
		Status string `json:"status"`
		Error  string `json:"error"`
		Series []struct {
			Scope     string       `json:"scope"`
			Pointlist [][]*float64 `json:"pointlist"`
		} `json:"series"`
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("datadog: unreadable response: %v", err)
	}
	if r.Error != "" {
		return nil, fmt.Errorf("datadog: %s", r.Error)
	}
	if len(r.Series) == 0 {
		return nil, errors.New("datadog returned no series for this query")
	}
	if len(r.Series) > 1 {
		return nil, fmt.Errorf("datadog returned %d series; the query must return exactly one (aggregate it, e.g. sum:...{...})", len(r.Series))
	}
	var out []float64
	for _, p := range r.Series[0].Pointlist {
		if len(p) == 2 && p[1] != nil {
			out = append(out, *p[1])
		}
	}
	return out, nil
}

// ---- Google Sheets --------------------------------------------------------

type sheets struct {
	id, token string
}

// googleToken exchanges the service account key for a short-lived token. The
// token endpoint is a constant, never taken from the key file.
func googleToken(keyJSON string) string {
	var key struct {
		Email string `json:"client_email"`
		PEM   string `json:"private_key"`
	}
	w.True(json.Unmarshal([]byte(keyJSON), &key) == nil && key.Email != "" && key.PEM != "",
		"google-service-account is not a service account JSON key (client_email, private_key)")
	block, _ := pem.Decode([]byte(key.PEM))
	w.True(block != nil, "google-service-account: private_key is not PEM")
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	w.True(err == nil, "google-service-account: private_key: %v", err)
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	w.True(ok, "google-service-account: private_key is not an RSA key")

	b64 := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	now := time.Now().Unix()
	header := b64([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims := b64(w.Check(json.Marshal(map[string]any{
		"iss": key.Email, "scope": sheetsScope, "aud": googleTokenURL, "iat": now, "exp": now + 3600,
	})))
	sum := sha256.Sum256([]byte(header + "." + claims))
	sig := w.Check(rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, sum[:]))
	assertion := header + "." + claims + "." + b64(sig)

	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}}
	req := w.Check(http.NewRequest("POST", googleTokenURL, strings.NewReader(form.Encode())))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	data, status, err := do(req, []byte(form.Encode()))
	w.True(err == nil, "google token: %v", err)
	w.True(status == http.StatusOK, "google token: HTTP %d: %s", status, clip(data))
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	w.True(json.Unmarshal(data, &tok) == nil && tok.AccessToken != "", "google token: no access_token in the response")
	return tok.AccessToken
}

func (s sheets) call(method, path string, body any) []byte {
	var payload []byte
	if body != nil {
		payload = w.Check(json.Marshal(body))
	}
	req := w.Check(http.NewRequest(method, sheetsAPI+s.id+path, bytes.NewReader(payload)))
	req.Header.Set("Authorization", "Bearer "+s.token)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	data, status, err := do(req, payload)
	w.True(err == nil, "sheets %s %s: %v", method, path, err)
	w.True(status == http.StatusOK, "sheets %s: HTTP %d: %s (is the sheet shared with the service account, and the tab name right?)", path, status, clip(data))
	return data
}

func quoteTab(tab string) string { return "'" + strings.ReplaceAll(tab, "'", "''") + "'" }

func colName(i int) string { // 0-based: 0 = A, 26 = AA
	s := ""
	for i++; i > 0; i = (i - 1) / 26 {
		s = string(rune('A'+(i-1)%26)) + s
	}
	return s
}

type cellWrite struct {
	Range  string  `json:"range"`
	Values [][]any `json:"values"`
}

// ---- main -----------------------------------------------------------------

func main() {
	w.Main(func() {
		id, _ := arg("spreadsheet")
		if m := sheetURL.FindStringSubmatch(id); m != nil {
			id = m[1]
		}
		w.True(sheetIDRE.MatchString(id), "spreadsheet must be a Google spreadsheet id or its docs.google.com URL")
		tab := argOr("sheet", "Sheet1")
		defaultAgg := argOr("agg", "avg")
		_, err := aggregate([]float64{1}, defaultAgg)
		w.True(err == nil, "agg: %v", err)
		site := argOr("site", "datadoghq.com")
		w.True(siteRE.MatchString(site), "site must be one of the Datadog sites, not %q", site)
		dryRun := argOr("dry-run", "") == "true"

		now := time.Now().UTC()
		last := lastCompleteWeek(now)
		current := last.AddDate(0, 0, 7)
		// The target weeks are recomputed on every run. By default they are the
		// week in progress, whose value so far is replaced each time, and the
		// one before it, so that a week's last partial value is replaced by its
		// final one on the first run after it ends.
		var targets []string
		for _, l := range strings.Split(argOr("weeks", "last,current"), ",") {
			l = strings.TrimSpace(l)
			switch l {
			case "last":
				l = weekLabel(last)
			case "current":
				l = weekLabel(current)
			}
			start, err := parseWeek(l)
			w.True(err == nil, "weeks: %v", err)
			w.True(!start.After(current), "weeks: %s has not started yet (the current week is %s)", l, weekLabel(current))
			targets = append(targets, l)
		}

		dd := datadog{host: site, apiKey: secret(ddAPIKeyFile), appKey: secret(ddAppKeyFile)}
		sh := sheets{id: id, token: googleToken(secret(googleKeyFile))}

		var vr struct {
			Values [][]string `json:"values"`
		}
		w.True(json.Unmarshal(sh.call("GET", "/values/"+url.PathEscape(quoteTab(tab)), nil), &vr) == nil, "sheets: unreadable values")
		grid := vr.Values
		w.True(len(grid) > 0, "the tab %q is empty: row 1 must hold the headers", tab)
		cell := func(r, c int) string {
			if r < len(grid) && c < len(grid[r]) {
				return strings.TrimSpace(grid[r][c])
			}
			return ""
		}

		var writes []cellWrite
		set := func(r, c int, v any) {
			writes = append(writes, cellWrite{quoteTab(tab) + "!" + colName(c) + strconv.Itoa(r+1), [][]any{{v}}})
		}

		// Columns: the queries, week labels, the optional agg column, and any
		// new target weeks.
		weekCol := map[string]int{}
		queryCol, aggCol := -1, -1
		for c := range grid[0] {
			h := cell(0, c)
			if weekRE.MatchString(h) {
				weekCol[h] = c
			} else if strings.EqualFold(h, "query") {
				queryCol = c
			} else if strings.EqualFold(h, "agg") {
				aggCol = c
			}
		}
		w.True(queryCol >= 0, "the tab %q has no column headed \"query\" in row 1", tab)
		next := len(grid[0])
		if next < 1 {
			next = 1
		}
		isTarget := map[string]bool{}
		for _, t := range targets {
			isTarget[t] = true
			if _, ok := weekCol[t]; !ok {
				weekCol[t] = next
				set(0, next, t)
				next++
			}
		}

		var log []string
		written, failed, skipped := 0, 0, 0
		for r := 1; r < len(grid); r++ {
			query := cell(r, queryCol)
			if query == "" || strings.HasPrefix(query, "#") {
				continue
			}
			how := defaultAgg
			if aggCol >= 0 && cell(r, aggCol) != "" {
				how = strings.ToLower(cell(r, aggCol))
			}
			for label, c := range weekCol {
				start, err := parseWeek(label)
				if err != nil {
					continue
				}
				if !isTarget[label] {
					// Any other column is only backfilled: a complete week's
					// blank cells.
					if start.After(last) {
						continue
					}
					if cell(r, c) != "" {
						skipped++
						continue
					}
				}
				rolled, err := hourly(query, how)
				var points []float64
				if err == nil {
					points, err = dd.weekPoints(rolled, start)
				}
				var v float64
				if err == nil {
					v, err = aggregate(points, how)
				}
				if err != nil {
					failed++
					log = append(log, fmt.Sprintf("row %d %s: FAILED: %v", r+1, label, err))
					continue
				}
				set(r, c, v)
				written++
				log = append(log, fmt.Sprintf("row %d %s: %s = %g (%d points)", r+1, label, how, v, len(points)))
			}
		}

		mode := "wrote"
		if dryRun {
			mode = "dry run, would write"
		} else if len(writes) > 0 {
			sh.call("POST", "/values:batchUpdate", map[string]any{"valueInputOption": "RAW", "data": writes})
		}
		w.Report(fmt.Sprintf("%s %d cells (%d failed, %d already filled) in %s, weeks %s\n%s\n",
			mode, written, failed, skipped, tab, strings.Join(targets, ","), strings.Join(log, "\n")))
	})
}
