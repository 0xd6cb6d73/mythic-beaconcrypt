// Command rawclient drives Beaconcrypt beacons for the fiend harness.
//
// It reads one JSON request per line on stdin and writes one JSON reply per
// line on stdout. Byte fields are base64, as encoding/json encodes []byte.
// The harness does all transport; this process only holds beacon state.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"

	beaconcrypt "github.com/0xd6cb6d73/beaconcrypt/go"
)

type request struct {
	Op              string   `json:"op"`
	Client          string   `json:"client"`
	ServerKID       string   `json:"server_kid"`
	ServerPublicKey []byte   `json:"server_public_key"`
	ServerMLDSAKey  []byte   `json:"server_mldsa_public_key"`
	Data            []byte   `json:"data"`
	Items           [][]byte `json:"items"`
	Count           int      `json:"count"`
}

type outcome struct {
	OK    bool   `json:"ok"`
	Data  []byte `json:"data,omitempty"`
	Error string `json:"error,omitempty"`
	// Kind is how the error relates to the library's sentinels: Poseidon
	// treats only the exact ErrCrypto and ErrEmptyData as non-terminal.
	Kind string `json:"kind,omitempty"`
}

type reply struct {
	outcome
	Backend  string    `json:"backend,omitempty"`
	Many     [][]byte  `json:"many,omitempty"`
	Outcomes []outcome `json:"outcomes,omitempty"`
}

func classify(err error) string {
	switch {
	case err == beaconcrypt.ErrCrypto:
		return "ErrCrypto"
	case err == beaconcrypt.ErrEmptyData:
		return "ErrEmptyData"
	case errors.Is(err, beaconcrypt.ErrCrypto):
		return "wrapped-ErrCrypto"
	case errors.Is(err, beaconcrypt.ErrEmptyData):
		return "wrapped-ErrEmptyData"
	default:
		return "other"
	}
}

func result(data []byte, err error) outcome {
	if err != nil {
		return outcome{Error: err.Error(), Kind: classify(err)}
	}
	return outcome{OK: true, Data: data}
}

func main() {
	beacons := map[string]*beaconcrypt.Beacon{}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 128<<20)
	out := json.NewEncoder(os.Stdout)
	for in.Scan() {
		var req request
		var rep reply
		if err := json.Unmarshal(in.Bytes(), &req); err != nil {
			rep.outcome = outcome{Error: "bad request: " + err.Error(), Kind: "harness"}
			_ = out.Encode(rep)
			continue
		}
		beacon := beacons[req.Client]
		if beacon == nil && req.Op != "hello" && req.Op != "new" {
			rep.outcome = outcome{Error: fmt.Sprintf("no client %q", req.Client), Kind: "harness"}
			_ = out.Encode(rep)
			continue
		}
		switch req.Op {
		case "hello":
			rep.OK, rep.Backend = true, backend
		case "new":
			kid, err := strconv.ParseUint(req.ServerKID, 10, 64)
			if err != nil {
				rep.outcome = result(nil, err)
				break
			}
			created, err := beaconcrypt.NewBeacon(kid, req.ServerPublicKey, req.ServerMLDSAKey)
			if err == nil {
				if old := beacons[req.Client]; old != nil {
					old.Close()
				}
				beacons[req.Client] = created
			}
			rep.outcome = result(nil, err)
		case "registration":
			rep.outcome = result(beacon.GenerateRegistration())
		case "process":
			rep.outcome = result(beacon.ProcessInitialMessage(req.Data))
		case "process_many":
			// Every item goes to the same beacon in order; one reply lists each outcome.
			for _, item := range req.Items {
				rep.Outcomes = append(rep.Outcomes, result(beacon.ProcessInitialMessage(item)))
			}
			rep.OK = true
		case "encrypt":
			rep.outcome = result(beacon.EncryptToServer(req.Data))
		case "encrypt_many":
			rep.OK = true
			for range req.Count {
				ciphertext, err := beacon.EncryptToServer(req.Data)
				if err != nil {
					rep.outcome = result(nil, err)
					break
				}
				rep.Many = append(rep.Many, ciphertext)
			}
		case "decrypt":
			rep.outcome = result(beacon.DecryptServerMessage(req.Data))
		case "close":
			beacon.Close()
			delete(beacons, req.Client)
			rep.OK = true
		default:
			rep.outcome = outcome{Error: "unknown op " + req.Op, Kind: "harness"}
		}
		if err := out.Encode(rep); err != nil {
			os.Exit(2)
		}
	}
	for _, beacon := range beacons {
		beacon.Close()
	}
}
