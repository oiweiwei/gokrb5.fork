package client

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/oiweiwei/gokrb5.fork/v9/config"
	"github.com/oiweiwei/gokrb5.fork/v9/crypto"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/errorcode"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/etypeID"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/keyusage"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/nametype"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/patype"
	"github.com/oiweiwei/gokrb5.fork/v9/keytab"
	"github.com/oiweiwei/gokrb5.fork/v9/messages"
	"github.com/oiweiwei/gokrb5.fork/v9/types"
)

var testPinned = time.Date(2021, 12, 20, 10, 0, 0, 0, time.UTC)

func TestSettingsNow(t *testing.T) {
	t.Parallel()
	east := time.FixedZone("east", 3*3600)
	for _, tc := range []struct {
		name  string
		clock func() time.Time
		want  time.Time // zero: within a minute of time.Now
	}{
		{"default", nil, time.Time{}},
		{"pinned", func() time.Time { return testPinned }, testPinned},
		{"utc", func() time.Time { return testPinned.In(east) }, testPinned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts []func(*Settings)
			if tc.clock != nil {
				opts = append(opts, Clock(tc.clock))
			}
			got := NewSettings(opts...).Now()
			if got.Location() != time.UTC {
				t.Errorf("location %v, want UTC", got.Location())
			}
			if tc.want.IsZero() {
				if d := time.Since(got); d < 0 || d > time.Minute {
					t.Errorf("now %v is not the local clock", got)
				}
			} else if !got.Equal(tc.want) {
				t.Errorf("now %v, want %v", got, tc.want)
			}
		})
	}
}

// TestClockTicketValidity: cache entries and TGT sessions issued by a KDC whose clock is
// in the past are valid under Clock and expired under the local clock.
func TestClockTicketValidity(t *testing.T) {
	t.Parallel()
	spn := "HTTP/host.test.gokrb5"
	for _, tc := range []struct {
		name  string
		clock func() time.Time
		valid bool
	}{
		{"pinned", func() time.Time { return testPinned }, true},
		{"local", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts []func(*Settings)
			if tc.clock != nil {
				opts = append(opts, Clock(tc.clock))
			}
			cl := NewWithKeytab("user", "TEST.GOKRB5", keytab.New(), config.New(), opts...)
			tkt := messages.Ticket{SName: types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, spn)}
			start := testPinned.Add(-time.Hour)
			cl.cache.addEntry(tkt, start, start, testPinned.Add(9*time.Hour), testPinned.Add(9*time.Hour), types.EncryptionKey{})
			if _, _, ok := cl.GetCachedTicket(spn); ok != tc.valid {
				t.Errorf("cached ticket ok=%v, want %v", ok, tc.valid)
			}
			cl.sessions.Entries["TEST.GOKRB5"] = &session{realm: "TEST.GOKRB5", authTime: start, endTime: testPinned.Add(9 * time.Hour),
				renewTill: testPinned.Add(9 * time.Hour)}
			// a session needing a refresh logs in again, which fails without a KDC
			if err := cl.ensureValidSession("TEST.GOKRB5"); (err == nil) != tc.valid {
				t.Errorf("ensureValidSession: %v, want valid=%v", err, tc.valid)
			}
		})
	}
}

// fakeKDC answers each TCP request with the KRB-ERROR of reply.
type fakeKDC struct {
	reply func(req []byte) messages.KRBError
}

func (k *fakeKDC) Dial(network, _ string) (net.Conn, error) {
	c, s := net.Pipe()
	go func() {
		defer s.Close()
		var hdr [4]byte
		if _, err := io.ReadFull(s, hdr[:]); err != nil {
			return
		}
		req := make([]byte, binary.BigEndian.Uint32(hdr[:]))
		if _, err := io.ReadFull(s, req); err != nil {
			return
		}
		e := k.reply(req)
		b, _ := e.Marshal()
		s.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...))
	}()
	return c, nil
}

// TestClockKDCRequests: the AS-REQ till, the PA-ENC-TIMESTAMP and the TGS authenticator follow Clock.
func TestClockKDCRequests(t *testing.T) {
	t.Parallel()
	const realm = "TEST.GOKRB5"
	cfg, err := config.NewFromString("[libdefaults]\n default_realm = " + realm + "\n udp_preference_limit = 1\n noaddresses = true\n ticket_lifetime = 10h\n" +
		"[realms]\n " + realm + " = {\n  kdc = kdc.test.gokrb5:88\n }\n")
	if err != nil {
		t.Fatal(err)
	}
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice")
	key, _, err := crypto.GetKeyFromPassword("Password", cname, realm, etypeID.AES256_CTS_HMAC_SHA1_96, nil)
	if err != nil {
		t.Fatal(err)
	}
	kt := keytab.New()
	if err := kt.AddEntry("krbtgt/"+realm, realm, "krbtgt", testPinned, 2, etypeID.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatal(err)
	}
	tgt, skey, err := messages.NewTicket(cname, realm, types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/"+realm), realm,
		types.NewKrbFlags(), kt, etypeID.AES256_CTS_HMAC_SHA1_96, 2, testPinned, testPinned, testPinned.Add(10*time.Hour), testPinned.Add(10*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		clock func() time.Time
		want  time.Time
	}{
		{"pinned", func() time.Time { return testPinned }, testPinned},
		{"offset", func() time.Time { return testPinned.Add(-90 * time.Minute) }, testPinned.Add(-90 * time.Minute)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stamps, tills []time.Time
			kdc := &fakeKDC{reply: func(b []byte) messages.KRBError {
				var as messages.ASReq
				if as.Unmarshal(b) == nil {
					tills = append(tills, as.ReqBody.Till)
					for _, pa := range as.PAData {
						if pa.PADataType != patype.PA_ENC_TIMESTAMP {
							continue
						}
						var ed types.EncryptedData
						var ts types.PAEncTSEnc
						if err := ed.Unmarshal(pa.PADataValue); err != nil {
							t.Error(err)
						} else if pt, err := crypto.DecryptEncPart(ed, key, keyusage.AS_REQ_PA_ENC_TIMESTAMP); err != nil || ts.Unmarshal(pt) != nil {
							t.Errorf("pa-enc-timestamp: %v", err)
						}
						stamps = append(stamps, ts.PATimestamp)
						return messages.NewKRBError(as.ReqBody.SName, realm, errorcode.KDC_ERR_PREAUTH_FAILED, "stop")
					}
					return messages.NewKRBError(as.ReqBody.SName, realm, errorcode.KDC_ERR_PREAUTH_REQUIRED, "")
				}
				var tgs messages.TGSReq
				var ap messages.APReq
				if tgs.Unmarshal(b) != nil || len(tgs.PAData) == 0 || ap.Unmarshal(tgs.PAData[0].PADataValue) != nil {
					t.Error("neither AS-REQ nor TGS-REQ")
					return messages.KRBError{}
				}
				tills = append(tills, tgs.ReqBody.Till)
				if err := ap.DecryptAuthenticator(skey); err != nil {
					t.Error(err)
				}
				stamps = append(stamps, ap.Authenticator.CTime)
				return messages.NewKRBError(tgs.ReqBody.SName, realm, errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN, "stop")
			}}
			cl := NewWithPassword("alice", realm, "Password", cfg, Dialer(kdc), Clock(tc.clock), DisablePAFXFAST(true), AssumePreAuthentication(true))
			cl.Config.LibDefaults.DefaultTktEnctypeIDs = []int32{etypeID.AES256_CTS_HMAC_SHA1_96}
			cl.Config.LibDefaults.PreferredPreauthTypes = []int{int(etypeID.AES256_CTS_HMAC_SHA1_96)}
			if err := cl.Login(); err == nil {
				t.Fatal("login: want KDC_ERR_PREAUTH_FAILED")
			}
			if _, _, err := cl.TGSREQGenerateAndExchange(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "HTTP/host"), realm, tgt, skey, false); err == nil {
				t.Fatal("tgs: want KDC_ERR_S_PRINCIPAL_UNKNOWN")
			}
			// AS-REQ with PA-ENC-TIMESTAMP, then the TGS-REQ
			if len(tills) != 2 || len(stamps) != 2 {
				t.Fatalf("tills %v stamps %v", tills, stamps)
			}
			for i, ti := range tills {
				if !ti.Equal(tc.want.Add(10 * time.Hour).Truncate(time.Second)) {
					t.Errorf("till[%d] %v, want %v", i, ti, tc.want.Add(10*time.Hour))
				}
			}
			for i, ts := range stamps {
				if !ts.Truncate(time.Second).Equal(tc.want) {
					t.Errorf("stamp[%d] %v, want %v", i, ts, tc.want)
				}
			}
		})
	}
}
