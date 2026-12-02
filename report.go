package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
//  Result rendering (console)
// ---------------------------------------------------------------------------

func renderResult(r *AnalysisResult) {
	clear()
	banner()
	fmt.Println("  " + col("⬡  RESULT — "+r.Tool, B+CY))
	fmt.Println("  " + col("target : ", DIM) + col(nz(r.Target, "(none)"), W))
	fmt.Println("  " + col("time   : ", DIM) + col(r.When, W))
	gc := gradeColor(r.Grade)
	fmt.Println("  " + col("grade  : ", DIM) + col(r.Grade, gc) + col("  ("+gradeMeaning(r.Grade)+")", GY))
	fmt.Println()
	if len(r.Stats) > 0 {
		fmt.Println("  " + col("⬡ STATISTICS", B+CY))
		keys := make([]string, 0, len(r.Stats))
		for k := range r.Stats {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("   %s %s\n", col(pad(k+":", 22), GY), col(r.Stats[k], W))
		}
		fmt.Println()
	}
	renderSevHistogram(r.Findings)
	if len(r.Findings) == 0 {
		okMsg("no findings")
	} else {
		fmt.Println("  " + col(fmt.Sprintf("⬡ FINDINGS (%d)", len(r.Findings)), B+CY))
		line(64)
		for _, f := range r.Findings {
			renderFinding(f)
		}
	}
	if tm := topMitre(r.Findings, 6); len(tm) > 0 {
		fmt.Println()
		fmt.Println("  " + col("⬡ TOP MITRE ATT&CK", B+CY))
		for _, m := range tm {
			info(m)
		}
	}
	if len(r.Notes) > 0 {
		fmt.Println()
		fmt.Println("  " + col("⬡ NOTES", B+CY))
		for _, n := range r.Notes {
			info(n)
		}
	}
}

func renderFinding(f Finding) {
	tag := col("["+f.Severity+"]", sevColor(f.Severity))
	fmt.Printf("  %s %s %s\n", tag, col(f.ID, DR), col(f.Title, W+B))
	if f.Category != "" {
		fmt.Println("      " + col("category : ", GY) + col(f.Category, W))
	}
	for _, ln := range wrap(f.Detail, 60) {
		fmt.Println("      " + col(ln, W))
	}
	if f.Evidence != "" {
		for _, ln := range wrap("evidence: "+f.Evidence, 60) {
			fmt.Println("      " + col(ln, GY))
		}
	}
	if f.Remediation != "" {
		for _, ln := range wrap("fix: "+f.Remediation, 60) {
			fmt.Println("      " + col(ln, GRN))
		}
	}
	if len(f.Mitre) > 0 {
		fmt.Println("      " + col("mitre: "+strings.Join(f.Mitre, ", "), R))
	}
	fmt.Println()
}

// ---------------------------------------------------------------------------
//  Export engine — TXT / MD / JSON / CSV / SARIF 2.1.0
// ---------------------------------------------------------------------------

func emitExport(r *AnalysisResult) {
	format := strings.ToLower(strings.TrimSpace(*flFormat))
	var data string
	switch format {
	case "", "txt":
		data = exportTXT(r)
	case "md", "markdown":
		data = exportMD(r)
	case "json":
		data = exportJSON(r)
	case "csv":
		data = exportCSV(r)
	case "sarif":
		data = exportSARIF(r)
	default:
		errMsg("unknown format: " + format + " (use txt|md|json|csv|sarif)")
		return
	}
	if *flOutput == "" {
		// Pretty render covers the default txt view; still emit txt when quiet.
		if format != "txt" || *flQuiet {
			fmt.Println(data)
		}
		return
	}
	if err := os.WriteFile(*flOutput, []byte(data), 0644); err != nil {
		errMsg("write failed: " + err.Error())
		return
	}
	okMsg(fmt.Sprintf("wrote %s (%d bytes, %s)", *flOutput, len(data), format))
}

func exportTXT(r *AnalysisResult) string {
	var b strings.Builder
	b.WriteString("OWL " + APPNAME + " — " + TAGLINE + "\n")
	b.WriteString("author khaled.s.haddad  owlsec.org\n")
	b.WriteString(strings.Repeat("=", 64) + "\n")
	b.WriteString("target : " + nz(r.Target, "(none)") + "\n")
	b.WriteString("time   : " + r.When + "\n")
	b.WriteString("grade  : " + r.Grade + " (" + gradeMeaning(r.Grade) + ")\n")
	b.WriteString("mitre  : " + MITRE_PRIMARY + " " + strings.Join(MITRE_TAGS, " ") + "\n\n")
	if len(r.Stats) > 0 {
		b.WriteString("STATISTICS\n" + strings.Repeat("-", 64) + "\n")
		for _, k := range sortedKeys(r.Stats) {
			b.WriteString("  " + pad(k+":", 24) + r.Stats[k] + "\n")
		}
		b.WriteString("\n")
	}
	b.WriteString(fmt.Sprintf("FINDINGS (%d)\n", len(r.Findings)))
	b.WriteString(strings.Repeat("-", 64) + "\n")
	for _, f := range r.Findings {
		b.WriteString(fmt.Sprintf("[%s] %s  %s\n", f.Severity, f.ID, f.Title))
		if f.Category != "" {
			b.WriteString("    category   : " + f.Category + "\n")
		}
		if f.Detail != "" {
			b.WriteString("    detail     : " + f.Detail + "\n")
		}
		if f.Evidence != "" {
			b.WriteString("    evidence   : " + f.Evidence + "\n")
		}
		if f.Remediation != "" {
			b.WriteString("    remediation: " + f.Remediation + "\n")
		}
		if len(f.Mitre) > 0 {
			b.WriteString("    mitre      : " + strings.Join(f.Mitre, ", ") + "\n")
		}
		b.WriteString("    score      : " + strconv.Itoa(f.Score) + "\n\n")
	}
	for _, n := range r.Notes {
		b.WriteString("note: " + n + "\n")
	}
	return b.String()
}

func exportMD(r *AnalysisResult) string {
	var b strings.Builder
	b.WriteString("# OWL " + APPNAME + " — " + TAGLINE + "\n\n")
	b.WriteString("*author khaled.s.haddad · owlsec.org*\n\n")
	b.WriteString("| field | value |\n|---|---|\n")
	b.WriteString("| target | " + mdEsc(nz(r.Target, "(none)")) + " |\n")
	b.WriteString("| time | " + mdEsc(r.When) + " |\n")
	b.WriteString("| grade | **" + r.Grade + "** (" + gradeMeaning(r.Grade) + ") |\n")
	b.WriteString("| mitre | " + MITRE_PRIMARY + " " + strings.Join(MITRE_TAGS, " ") + " |\n\n")
	if len(r.Stats) > 0 {
		b.WriteString("## Statistics\n\n| metric | value |\n|---|---|\n")
		for _, k := range sortedKeys(r.Stats) {
			b.WriteString("| " + mdEsc(k) + " | " + mdEsc(r.Stats[k]) + " |\n")
		}
		b.WriteString("\n")
	}
	b.WriteString(fmt.Sprintf("## Findings (%d)\n\n", len(r.Findings)))
	for _, f := range r.Findings {
		b.WriteString("### [" + f.Severity + "] " + mdEsc(f.Title) + " `" + f.ID + "`\n\n")
		if f.Category != "" {
			b.WriteString("- **category:** " + mdEsc(f.Category) + "\n")
		}
		if f.Detail != "" {
			b.WriteString("- **detail:** " + mdEsc(f.Detail) + "\n")
		}
		if f.Evidence != "" {
			b.WriteString("- **evidence:** `" + f.Evidence + "`\n")
		}
		if f.Remediation != "" {
			b.WriteString("- **remediation:** " + mdEsc(f.Remediation) + "\n")
		}
		if len(f.Mitre) > 0 {
			b.WriteString("- **mitre:** " + strings.Join(f.Mitre, ", ") + "\n")
		}
		b.WriteString("- **score:** " + strconv.Itoa(f.Score) + "\n\n")
	}
	return b.String()
}

func exportJSON(r *AnalysisResult) string {
	payload := map[string]interface{}{
		"tool":         APPNAME,
		"tagline":      TAGLINE,
		"version":      VERSION,
		"author":       "khaled.s.haddad",
		"website":      "owlsec.org",
		"mitrePrimary": MITRE_PRIMARY,
		"mitreTags":    MITRE_TAGS,
		"result":       r,
	}
	buf, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "{\"error\":\"" + err.Error() + "\"}"
	}
	return string(buf)
}

func exportCSV(r *AnalysisResult) string {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.Write([]string{"id", "severity", "category", "title", "detail", "evidence", "remediation", "mitre", "score"})
	for _, f := range r.Findings {
		w.Write([]string{
			f.ID, f.Severity, f.Category, f.Title, f.Detail, f.Evidence,
			f.Remediation, strings.Join(f.Mitre, " "), strconv.Itoa(f.Score),
		})
	}
	w.Flush()
	return buf.String()
}

func exportSARIF(r *AnalysisResult) string {
	rules := map[string]bool{}
	var ruleList []map[string]interface{}
	var results []map[string]interface{}
	for _, f := range r.Findings {
		if !rules[f.ID] {
			rules[f.ID] = true
			ruleList = append(ruleList, map[string]interface{}{
				"id":               f.ID,
				"name":             f.Title,
				"shortDescription": map[string]string{"text": f.Title},
				"fullDescription":  map[string]string{"text": nz(f.Detail, f.Title)},
				"helpUri":          "https://owlsec.org",
				"properties": map[string]interface{}{
					"category": f.Category,
					"mitre":    f.Mitre,
				},
			})
		}
		results = append(results, map[string]interface{}{
			"ruleId": f.ID,
			"level":  sarifLevel(f.Severity),
			"message": map[string]string{
				"text": f.Title + ". " + f.Detail + nzPrefix(" Evidence: ", f.Evidence),
			},
			"properties": map[string]interface{}{
				"severity": f.Severity,
				"score":    f.Score,
				"mitre":    f.Mitre,
			},
			"locations": []map[string]interface{}{
				{
					"physicalLocation": map[string]interface{}{
						"artifactLocation": map[string]string{"uri": nz(r.Target, APPNAME)},
					},
				},
			},
		})
	}
	sarif := map[string]interface{}{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]interface{}{
			{
				"tool": map[string]interface{}{
					"driver": map[string]interface{}{
						"name":           APPNAME,
						"fullName":       "OWL " + APPNAME + " — " + TAGLINE,
						"version":        VERSION,
						"informationUri": "https://owlsec.org",
						"organization":   "owlsec.org / khaled.s.haddad",
						"rules":          ruleList,
					},
				},
				"results": results,
				"properties": map[string]interface{}{
					"grade":        r.Grade,
					"mitrePrimary": MITRE_PRIMARY,
					"target":       r.Target,
				},
			},
		},
	}
	buf, err := json.MarshalIndent(sarif, "", "  ")
	if err != nil {
		return "{\"error\":\"" + err.Error() + "\"}"
	}
	return string(buf)
}
