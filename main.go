// OUACBypass — UAC Bypass Technique Catalog
// OWL Batch-3 offensive security toolkit.
// Author : khaled.s.haddad    Website : owlsec.org
// Language: Go (standard library only; static, CGO-free build).
// AUTHORIZED TESTING ONLY. See --howto for the legal & ethical warning.


package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

var (
	flHelp    = flag.Bool("help", false, "show rich usage help and exit")
	flH       = flag.Bool("h", false, "alias for --help")
	flVersion = flag.Bool("version", false, "print version and exit")
	flHowto   = flag.Bool("howto", false, "show the HOW TO USE screen and exit")
	flDemo    = flag.Bool("demo", false, "run a self-contained synthetic demonstration")
	flInput   = flag.String("input", "", "path to an input file to analyze")
	flPath    = flag.String("path", "", "alias for --input (subject path/file)")
	flTarget  = flag.String("target", "", "logical target name/label for the report")
	flFormat  = flag.String("format", "txt", "export format: txt|md|json|csv|sarif")
	flOutput  = flag.String("output", "", "write export to FILE instead of stdout")
	flNoColor = flag.Bool("no-color", false, "disable ANSI colors")
	flSelf    = flag.Bool("selftest", false, "run internal self-test and exit")
	flCatalog = flag.Bool("catalog", false, "print the built-in reference catalog and exit")
	flList    = flag.Bool("list", false, "alias for --catalog")
	flQuiet   = flag.Bool("quiet", false, "suppress banner in CLI export mode")
)

var lastResult *AnalysisResult

// ---------------------------------------------------------------------------
//  main
// ---------------------------------------------------------------------------

func main() {
	flag.Usage = usage
	flag.Parse()

	if *flNoColor {
		noColor = true
	}

	switch {
	case *flHelp || *flH:
		usage()
		return
	case *flVersion:
		fmt.Printf("%s %s  (author khaled.s.haddad, owlsec.org)\n", APPNAME, VERSION)
		return
	case *flSelf:
		os.Exit(runSelfTest())
	case *flHowto:
		printHowto()
		return
	case *flCatalog || *flList:
		printCatalog()
		return
	case *flDemo:
		res := domainDemoResult()
		if t := strings.TrimSpace(*flTarget); t != "" {
			res.Target = t
		}
		finalize(&res)
		lastResult = &res
		if !*flQuiet {
			renderResult(&res)
		}
		if *flOutput != "" || *flFormat != "txt" || *flQuiet {
			emitExport(&res)
		}
		return
	}

	in := firstNonEmpty(*flInput, *flPath)
	if in != "" {
		res, err := domainAnalyze(in)
		if err != nil {
			errMsg("analysis failed: " + err.Error())
			os.Exit(1)
		}
		if t := strings.TrimSpace(*flTarget); t != "" {
			res.Target = t
		}
		finalize(&res)
		lastResult = &res
		if !*flQuiet {
			renderResult(&res)
		}
		emitExport(&res)
		return
	}

	// No actionable flags -> interactive TUI.
	interactive()
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// finalize fills defaulted fields (timestamp, tool, grade) on a result.
func finalize(r *AnalysisResult) {
	if r.When == "" {
		r.When = time.Now().Format("2006-01-02 15:04:05 -0700")
	}
	if r.Tool == "" {
		r.Tool = APPNAME
	}
	if r.Stats == nil {
		r.Stats = map[string]string{}
	}
	if r.Grade == "" {
		r.Grade = gradeFromFindings(r.Findings)
	}
	sortFindings(r.Findings)
}

func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if sevRank(fs[i].Severity) != sevRank(fs[j].Severity) {
			return sevRank(fs[i].Severity) > sevRank(fs[j].Severity)
		}
		return fs[i].ID < fs[j].ID
	})
}

// ---------------------------------------------------------------------------
//  Usage / help
// ---------------------------------------------------------------------------
