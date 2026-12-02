package main


// ---------------------------------------------------------------------------
//  Score helpers used by graders
// ---------------------------------------------------------------------------

func riskBucket(score int) string {
	switch {
	case score >= 100:
		return "CRITICAL"
	case score >= 60:
		return "HIGH"
	case score >= 30:
		return "MEDIUM"
	case score >= 10:
		return "LOW"
	default:
		return "INFO"
	}
}

func combineGrades(gs ...string) string {
	worst := "A+"
	order := map[string]int{"A+": 0, "A": 1, "B": 2, "C": 3, "D": 4, "E": 5, "F": 6}
	for _, g := range gs {
		if order[g] > order[worst] {
			worst = g
		}
	}
	return worst
}
