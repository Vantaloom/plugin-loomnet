package public

type physicalLink struct {
	Peer                 string
	Outbound             bool
	RTT, Handshake, Rate int64
}
type publicCommand struct {
	Machine, Action, Host     string
	Stamp                     int64
	Port, Limit, Active, Mbps int
	Relay, Published          bool
	Allowed                   []string
	Links                     []physicalLink
}
type device struct{ ID, Name, FP, Address string }
type pathGrant struct {
	From, To, Via, Ticket string
	Cost                  int64
}
type directory struct {
	Self, Account, Endpoint     string
	Verified, Deadline, Latency int64
	Published                   bool
	Peers                       map[string]device
	Accept                      []string
	Routes                      []pathGrant
	Pins                        map[string]string
}
