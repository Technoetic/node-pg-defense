// A shipment manifest in Go: the fields a release carries, and which of them the run measured,
// the run stated, and the run never looked at.
package manifest

type Observation string

const (
	Measured    Observation = "measured"
	Stated      Observation = "stated"
	NotObserved Observation = "not-observed"
)

// Class is one defect a reader might be tempted to rule out from a report.
type Class struct {
	Defect string
	// Observation says how the evidence was obtained; only Measured and Stated can close a class,
	// and a class is closed when its evidence passed, not when it was left out.
	Observation Observation
}

// Unconfirmed lists the classes the report could not decide, in declaration order.
func Unconfirmed(classes []Class, passed map[string]bool) []string {
	var out []string
	for _, c := range classes {
		if c.Observation == NotObserved || !passed[c.Defect] {
			out = append(out, c.Defect)
		}
	}
	return out
}

// Complete is true only when every class was closed by evidence that ran and passed.
func Complete(classes []Class, passed map[string]bool) bool {
	return len(Unconfirmed(classes, passed)) == 0
}
