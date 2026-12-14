package db

import "net"

// Attack-path chaining (slice 3): lateral-movement inference.
//
// The DAG inference pass (InferAttackPathLinks) only links findings that share a
// lineage in ONE exploration graph — an enabler and a downstream finding the same
// run walked through. It cannot see a chain that spans two separate explorations,
// yet two findings sitting on the same internal network segment are a real
// lateral-movement path: once any enabler (RCE, working credentials, or an
// explicit pivot) lands you on that segment, every other host on it is in reach.
//
// This pass makes that path explicit. For each INTERNAL network segment it links
// every enabler finding on the segment to every non-enabler finding on the same
// segment ("this foothold puts the rest of the LAN in reach"). It is deliberately
// conservative:
//   - Internal segments only. Public hosts that merely share a /24 are weak
//     evidence (shared hosting, CDNs); a private /24 is one LAN the attacker owns
//     once they are on it. This also encodes the operator's own rule of thumb:
//     an RFC1918 host is a pivot by definition and part of the attack path.
//   - Enabler → non-enabler only. Enablers are never chained to each other, so the
//     pass adds no cycles and does not assert an order it cannot know between two
//     footholds.
//   - A lower confidence than the DAG pass: co-location is suggestive, lineage is
//     observed.
//
// Like InferAttackPathLinks it only inserts and is idempotent (AddFindingLink
// no-ops on an existing (from, target, kind) triple and keeps the first source), so
// the two passes compose: a pair the DAG already linked is left untouched, and a
// re-run adds nothing new.
const lateralLinkConfidence = 0.3

// reachFinding is the slice of a finding this pass needs: its id, the enabler link
// kind for edges out of it ("" when it is not an enabler), and whether it is an
// enabler at all (cached so the inner loop stays a map lookup).
type reachFinding struct {
	id      int64
	kind    string
	enabler bool
}

// InferLateralLinks derives source='inferred' finding_links between findings that
// share an internal network segment: every enabler on the segment → every
// non-enabler on it. See the package comment above for the rules. created counts
// links newly added by this run; scanned is the number of internal-network
// findings examined.
func (d *DB) InferLateralLinks() (created, scanned int, err error) {
	// One row per (finding, asset) pair, for assets that carry a network identity.
	// asset_ids holds asset-table ids; the regexp guard keeps a stray non-numeric
	// entry from breaking the ::bigint cast.
	rows, err := d.Query(`
SELECT f.id, COALESCE(f.vulnclass, ''), COALESCE(f.name, ''),
       COALESCE(a.ip, ''), COALESCE(a.c_segment::text, '')
FROM findings f
JOIN LATERAL jsonb_array_elements_text(
       CASE WHEN jsonb_typeof(f.asset_ids) = 'array' THEN f.asset_ids ELSE '[]'::jsonb END
     ) AS aid(val) ON true
JOIN assets a ON a.id = aid.val::bigint
WHERE aid.val ~ '^[0-9]+$'`)
	if err != nil {
		return 0, 0, err
	}

	meta := make(map[int64]*reachFinding)
	// segment key -> set of finding ids on that (internal) segment.
	segMembers := make(map[string]map[int64]struct{})
	for rows.Next() {
		var id int64
		var vulnclass, name, ip, cseg string
		if err := rows.Scan(&id, &vulnclass, &name, &ip, &cseg); err != nil {
			rows.Close()
			return 0, 0, err
		}
		seg, internal, ok := networkSegment(ip, cseg)
		if !ok || !internal {
			continue
		}
		if meta[id] == nil {
			kind, isEnabler := enablingLinkKind(vulnclass, name)
			meta[id] = &reachFinding{id: id, kind: kind, enabler: isEnabler}
		}
		if segMembers[seg] == nil {
			segMembers[seg] = make(map[int64]struct{})
		}
		segMembers[seg][id] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, 0, err
	}
	rows.Close()

	scanned = len(meta)

	// Net new links = rows added across the pass (it only inserts, and AddFindingLink
	// no-ops on conflict), counted the same way InferAttackPathLinks does.
	before, err := d.countFindingLinks()
	if err != nil {
		return 0, scanned, err
	}

	conf := lateralLinkConfidence
	for _, members := range segMembers {
		for eid := range members {
			e := meta[eid]
			if !e.enabler {
				continue
			}
			for fid := range members {
				if fid == eid || meta[fid].enabler {
					continue // enabler → non-enabler only; no self-links, no enabler↔enabler
				}
				tid := fid
				if _, err := d.AddFindingLink(eid, &tid, nil, e.kind, FindingLinkSourceInferred, &conf); err != nil {
					return 0, scanned, err
				}
			}
		}
	}

	after, err := d.countFindingLinks()
	if err != nil {
		return 0, scanned, err
	}
	return after - before, scanned, nil
}

// networkSegment derives a stable segment key for an asset from its explicit
// c_segment CIDR (preferred) or, failing that, its ip (an IPv4 /24 or IPv6 /64).
// internal reports whether that segment is a private/internal network — the only
// segments the lateral pass chains across. ok is false when the asset carries no
// usable network identity (e.g. a bare domain or app with no ip).
func networkSegment(ip, cseg string) (seg string, internal, ok bool) {
	if cseg != "" {
		if _, ipnet, err := net.ParseCIDR(cseg); err == nil {
			return ipnet.String(), internalIP(ipnet.IP), true
		}
	}
	if p := net.ParseIP(ip); p != nil {
		if v4 := p.To4(); v4 != nil {
			mask := net.CIDRMask(24, 32)
			n := net.IPNet{IP: v4.Mask(mask), Mask: mask}
			return n.String(), internalIP(v4), true
		}
		mask := net.CIDRMask(64, 128)
		n := net.IPNet{IP: p.Mask(mask), Mask: mask}
		return n.String(), internalIP(p), true
	}
	return "", false, false
}

// cgnat is the carrier-grade-NAT range 100.64.0.0/10 (RFC 6598), which Go's
// net.IP.IsPrivate does not treat as private but which is internal address space
// in practice.
var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// internalIP reports whether ip belongs to an internal/private network an attacker
// would have to already be inside to reach: RFC1918 and IPv6 ULA (IsPrivate), plus
// carrier-grade NAT. Loopback and link-local are deliberately excluded — they are
// host-local, not a LAN segment others sit on.
func internalIP(ip net.IP) bool {
	return ip.IsPrivate() || cgnat.Contains(ip)
}
