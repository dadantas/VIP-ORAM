package requests

type Request struct {
	Type    string // "GetUpdates", "Read", "Write"
	Payload []byte // gob encoded data for the request
}

type Response struct {
	Success bool
	Error   string
	Payload []byte // gob encoded data for the response
}
