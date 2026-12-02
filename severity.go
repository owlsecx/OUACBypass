package main

import "strings"

const (
	SevCrit = "CRITICAL"
	SevHigh = "HIGH"
	SevMed  = "MEDIUM"
	SevLow  = "LOW"
	SevInfo = "INFO"
)

func sevRank(s string) int {
	switch strings.ToUpper(s) {
	case SevCrit:
		return 5
	case SevHigh:
		return 4
	case SevMed:
		return 3
	case SevLow:
		return 2
	case SevInfo:
		return 1
	}
	return 0
}

func sevWeight(s string) int {
	switch strings.ToUpper(s) {
	case SevCrit:
		return 40
	case SevHigh:
		return 25
	case SevMed:
		return 12
	case SevLow:
		return 5
	case SevInfo:
		return 1
	}
	return 0
}

func sevColor(s string) string {
	switch strings.ToUpper(s) {
	case SevCrit:
		return R + B
	case SevHigh:
		return R
	case SevMed:
		return YLW
	case SevLow:
		return W
	default:
		return GY
	}
}

// sarifLevel maps a severity to a SARIF result level.
func sarifLevel(s string) string {
	switch strings.ToUpper(s) {
	case SevCrit, SevHigh:
		return "error"
	case SevMed:
		return "warning"
	case SevLow, SevInfo:
		return "note"
	}
	return "none"
}

// ---------------------------------------------------------------------------
//  Grading — convert a set of findings into an A+..F posture grade.
// ---------------------------------------------------------------------------

func gradeFromFindings(fs []Finding) string {
	risk := 0
	for _, f := range fs {
		risk += sevWeight(f.Severity)
	}
	switch {
	case risk == 0:
		return "A+"
	case risk <= 5:
		return "A"
	case risk <= 15:
		return "B"
	case risk <= 30:
		return "C"
	case risk <= 60:
		return "D"
	case risk <= 100:
		return "E"
	default:
		return "F"
	}
}

func gradeMeaning(g string) string {
	switch g {
	case "A+":
		return "no material exposure detected"
	case "A":
		return "minimal exposure; strong posture"
	case "B":
		return "minor issues; generally solid"
	case "C":
		return "moderate exposure; remediation advised"
	case "D":
		return "significant exposure; prioritize fixes"
	case "E":
		return "severe exposure; urgent remediation"
	default:
		return "critical exposure; immediate action required"
	}
}

func gradeColor(g string) string {
	switch g {
	case "A+", "A":
		return GRN + B
	case "B", "C":
		return YLW + B
	default:
		return R + B
	}
}

// ---------------------------------------------------------------------------
//  Global flags / state
// ---------------------------------------------------------------------------
