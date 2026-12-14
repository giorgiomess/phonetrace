# phonetrace
Infers minute-by-minute app usage of an iPhone from encrypted-traffic metadata alone (SNI, DNS, ASN, volumes), routed through WireGuard to a home server. End-to-end pipeline: conntrack/tshark capture, a rule-based classifier, ground truth from iOS Shortcuts, and a gradient-boosted model that lifts macro-F1 from 0.48 to 0.75 on unseen days.
