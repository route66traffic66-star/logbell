package rules

// AffectedLine is the line above the list of targets in the text of a digest: how many there are in all, and which of
// them follow, one a line.
const AffectedLine = "Affected (%d total, showing %d-%d):"

// Digest is one notification: the messages to send, more than one when its list is long, and
// the alerts they stand for.
type Digest struct {
	Group   string   // the digest it belongs to: a device and rule, or a device and incident
	Parts   []Alert  // the messages, in the order to send them
	Rows    []int64  // the alerts in it, see Alert.StoreID
	Alerts  int      // how many alerts, recoveries included
	Hits    int      // how many log lines set them off
	Targets []string // what they are about: ports, neighbours and so on
}

// Recoveries is the part of the notification that says what is over, for channels that hear nothing else of it.
func (d Digest) Recoveries() Digest {
	over := d
	over.Parts, over.Rows = nil, nil // the alerts stay with the notification they came with
	for _, a := range d.Parts {
		if a.Recovered {
			over.Parts = append(over.Parts, a)
		}
	}
	return over
}

// Single is the notification of one alert as it is.
func Single(a Alert) Digest {
	d := Digest{Parts: []Alert{a}, Alerts: 1, Hits: max(1, a.Count), Targets: []string{a.Key}}
	if a.StoreID > 0 {
		d.Rows = []int64{a.StoreID}
	}
	return d
}
