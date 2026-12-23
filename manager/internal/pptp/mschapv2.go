package pptp

import (
	"crypto/des"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"

	"golang.org/x/crypto/md4"
)

var (
	magicServerToClient = []byte("Magic server to client signing constant")
	magicPadToMore      = []byte("Pad to make it do more than one iteration")
	magicMasterKey      = []byte("This is the MPPE Master Key")
	magicServerSendKey  = []byte("On the client side, this is the receive key; on the server side, it is the send key.")
	magicServerRecvKey  = []byte("On the client side, this is the send key; on the server side, it is the receive key.")
	shsPad1             [40]byte
	shsPad2             = [40]byte{
		0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2,
		0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2,
		0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2,
		0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2,
	}
)

type mschapv2Result struct {
	AuthResponse string // "S=<40 uppercase hex>"
	SendKey      []byte // 16-byte MPPE-128 server send key
	RecvKey      []byte // 16-byte MPPE-128 server receive key
}

// VerifyMSCHAPv2 verifies a client MS-CHAPv2 response using the 16-byte NT hash
// (RFC 2759) and derives the 128-bit MPPE keys (RFC 3079).
func VerifyMSCHAPv2(username string, ntHash, authChallenge, peerChallenge, ntResponse []byte) (mschapv2Result, error) {
	if len(ntHash) != 16 || len(authChallenge) != 16 || len(peerChallenge) != 16 || len(ntResponse) != 24 {
		return mschapv2Result{}, errors.New("invalid MS-CHAPv2 parameter lengths")
	}
	// RFC 2759 Section 8.2: strip any DOMAIN\ prefix if present.
	if _, bare, ok := strings.Cut(username, `\`); ok {
		username = bare
	}
	challenge := challengeHash(peerChallenge, authChallenge, username)
	expected, err := challengeResponse(challenge, ntHash)
	if err != nil {
		return mschapv2Result{}, err
	}
	if subtle.ConstantTimeCompare(expected, ntResponse) != 1 {
		return mschapv2Result{}, errors.New("MS-CHAPv2 authentication failed")
	}
	hashHash := ntPasswordHashHash(ntHash)
	authResp := generateAuthenticatorResponse(hashHash, ntResponse, challenge)
	masterKey := getMasterKey(hashHash, ntResponse)
	return mschapv2Result{
		AuthResponse: authResp,
		SendKey:      getAsymmetricStartKey(masterKey, magicServerSendKey),
		RecvKey:      getAsymmetricStartKey(masterKey, magicServerRecvKey),
	}, nil
}

func challengeHash(peerChallenge, authChallenge []byte, username string) []byte {
	h := sha1.New()
	h.Write(peerChallenge)
	h.Write(authChallenge)
	h.Write([]byte(username))
	return h.Sum(nil)[:8]
}

func challengeResponse(challenge8, ntHash []byte) ([]byte, error) {
	var zp [21]byte
	copy(zp[:], ntHash)
	out := make([]byte, 24)
	for i := 0; i < 3; i++ {
		key := expandDESKey(zp[i*7 : (i+1)*7])
		block, err := des.NewCipher(key)
		if err != nil {
			return nil, err
		}
		block.Encrypt(out[i*8:(i+1)*8], challenge8)
	}
	return out, nil
}

func expandDESKey(key7 []byte) []byte {
	var key8 [8]byte
	key8[0] = key7[0] & 0xfe
	key8[1] = ((key7[0] << 7) | (key7[1] >> 1)) & 0xfe
	key8[2] = ((key7[1] << 6) | (key7[2] >> 2)) & 0xfe
	key8[3] = ((key7[2] << 5) | (key7[3] >> 3)) & 0xfe
	key8[4] = ((key7[3] << 4) | (key7[4] >> 4)) & 0xfe
	key8[5] = ((key7[4] << 3) | (key7[5] >> 5)) & 0xfe
	key8[6] = ((key7[5] << 2) | (key7[6] >> 6)) & 0xfe
	key8[7] = (key7[6] << 1) & 0xfe
	return key8[:]
}

func ntPasswordHashHash(ntHash []byte) []byte {
	h := md4.New()
	h.Write(ntHash)
	return h.Sum(nil)
}

func generateAuthenticatorResponse(hashHash, ntResponse, challenge8 []byte) string {
	h1 := sha1.New()
	h1.Write(hashHash)
	h1.Write(ntResponse)
	h1.Write(magicServerToClient)
	digest := h1.Sum(nil)

	h2 := sha1.New()
	h2.Write(digest)
	h2.Write(challenge8)
	h2.Write(magicPadToMore)
	return "S=" + strings.ToUpper(hex.EncodeToString(h2.Sum(nil)))
}

func getMasterKey(hashHash, ntResponse []byte) []byte {
	h := sha1.New()
	h.Write(hashHash)
	h.Write(ntResponse)
	h.Write(magicMasterKey)
	return h.Sum(nil)[:16]
}

func getAsymmetricStartKey(masterKey, magic []byte) []byte {
	h := sha1.New()
	h.Write(masterKey)
	h.Write(shsPad1[:])
	h.Write(magic)
	h.Write(shsPad2[:])
	return h.Sum(nil)[:16]
}

// encryptMPPEKey encrypts an MPPE key per RFC 2548 Section 2.4.2/2.4.3.
func encryptMPPEKey(key, secret, reqAuth []byte) ([]byte, error) {
	var salt [2]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	salt[0] |= 0x80
	return encryptMPPEKeyWithSalt(key, secret, reqAuth, salt[:]), nil
}

func encryptMPPEKeyWithSalt(key, secret, reqAuth, salt []byte) []byte {
	// Plaintext: 1-byte length + key, zero-padded to a 16-byte multiple.
	paddedLen := ((1 + len(key) + 15) / 16) * 16
	plain := make([]byte, paddedLen)
	plain[0] = byte(len(key))
	copy(plain[1:], key)

	out := make([]byte, 2+paddedLen)
	copy(out[:2], salt[:2])

	var prev []byte
	for offset := 0; offset < paddedLen; offset += 16 {
		h := md5.New()
		h.Write(secret)
		if offset == 0 {
			h.Write(reqAuth)
			h.Write(salt[:2])
		} else {
			h.Write(prev)
		}
		b := h.Sum(nil)
		cipherBlock := out[2+offset : 2+offset+16]
		for i := 0; i < 16; i++ {
			cipherBlock[i] = plain[offset+i] ^ b[i]
		}
		prev = cipherBlock
	}
	return out
}
