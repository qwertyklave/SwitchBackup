package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"sync"
)

var (
	ErrNotFound  = errors.New("kimlik bilgisi kasada bulunamadı")
	ErrDestroyed = errors.New("kasa kapatıldı")
)

// Credentials holds plaintext credentials transiently.
// Callers must invoke the wipe function returned by Decrypt immediately after use.
type Credentials struct {
	Username       string
	Password       string
	EnablePassword string
}

type encryptedEntry struct {
	username  string
	passCT    []byte
	enableCT  []byte
	passHas   bool
	enableHas bool
}

// Vault stores switch credentials exclusively in RAM encrypted with AES-256-GCM
// using a random ephemeral master key generated on startup.
// Nothing is ever written to disk, registry, %TEMP%, or %AppData%.
type Vault struct {
	mu        sync.RWMutex
	masterKey []byte
	aead      cipher.AEAD
	entries   map[string]encryptedEntry
	destroyed bool
}

// New creates a new in-memory AES-256-GCM encrypted credential vault.
func New() (*Vault, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		zeroBytes(key)
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		zeroBytes(key)
		return nil, err
	}
	return &Vault{
		masterKey: key,
		aead:      aead,
		entries:   make(map[string]encryptedEntry),
	}, nil
}

// Store encrypts and stores credentials in memory under the given id.
func (v *Vault) Store(id string, creds Credentials) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.destroyed {
		return ErrDestroyed
	}

	if old, ok := v.entries[id]; ok {
		zeroBytes(old.passCT)
		zeroBytes(old.enableCT)
	}

	passBytes := []byte(creds.Password)
	defer zeroBytes(passBytes)

	passCT, err := v.seal(passBytes)
	if err != nil {
		return err
	}

	entry := encryptedEntry{
		username: creds.Username,
		passCT:   passCT,
		passHas:  len(passBytes) > 0,
	}

	if creds.EnablePassword != "" {
		enableBytes := []byte(creds.EnablePassword)
		defer zeroBytes(enableBytes)
		enableCT, err := v.seal(enableBytes)
		if err != nil {
			zeroBytes(passCT)
			return err
		}
		entry.enableCT = enableCT
		entry.enableHas = true
	}

	v.entries[id] = entry
	return nil
}

// Update modifies username and optionally password / enable password.
// If updatePassword is false, the existing encrypted password is kept intact.
// If updateEnable is false, the existing encrypted enable password is kept intact.
func (v *Vault) Update(id, username, password, enablePassword string, updatePassword, updateEnable bool) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.destroyed {
		return ErrDestroyed
	}

	entry, ok := v.entries[id]
	if !ok {
		return ErrNotFound
	}
	entry.username = username

	if updatePassword {
		zeroBytes(entry.passCT)
		passBytes := []byte(password)
		defer zeroBytes(passBytes)
		ct, err := v.seal(passBytes)
		if err != nil {
			return err
		}
		entry.passCT = ct
		entry.passHas = len(passBytes) > 0
	}

	if updateEnable {
		zeroBytes(entry.enableCT)
		entry.enableCT = nil
		entry.enableHas = false
		if enablePassword != "" {
			enBytes := []byte(enablePassword)
			defer zeroBytes(enBytes)
			ct, err := v.seal(enBytes)
			if err != nil {
				return err
			}
			entry.enableCT = ct
			entry.enableHas = true
		}
	}

	v.entries[id] = entry
	return nil
}

// Decrypt temporarily decrypts credentials for use.
// Always defer the returned wipe function immediately.
func (v *Vault) Decrypt(id string) (Credentials, func(), error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.destroyed {
		return Credentials{}, func() {}, ErrDestroyed
	}

	entry, ok := v.entries[id]
	if !ok {
		return Credentials{}, func() {}, ErrNotFound
	}

	passPlain, err := v.open(entry.passCT)
	if err != nil {
		return Credentials{}, func() {}, err
	}

	var enablePlain []byte
	if entry.enableHas && len(entry.enableCT) > 0 {
		enablePlain, err = v.open(entry.enableCT)
		if err != nil {
			zeroBytes(passPlain)
			return Credentials{}, func() {}, err
		}
	}

	creds := Credentials{
		Username:       entry.username,
		Password:       string(passPlain),
		EnablePassword: string(enablePlain),
	}

	wipe := func() {
		zeroBytes(passPlain)
		zeroBytes(enablePlain)
		creds.Password = ""
		creds.EnablePassword = ""
	}
	return creds, wipe, nil
}

// Clone decrypts srcID transiently, re-encrypts with fresh nonces under dstID,
// and wipes all plaintext buffers immediately.
func (v *Vault) Clone(srcID, dstID string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.destroyed {
		return ErrDestroyed
	}

	src, ok := v.entries[srcID]
	if !ok {
		return ErrNotFound
	}

	passPlain, err := v.open(src.passCT)
	if err != nil {
		return err
	}
	defer zeroBytes(passPlain)

	newPassCT, err := v.seal(passPlain)
	if err != nil {
		return err
	}

	dst := encryptedEntry{
		username:  src.username,
		passCT:    newPassCT,
		passHas:   src.passHas,
		enableHas: src.enableHas,
	}

	if src.enableHas && len(src.enableCT) > 0 {
		enPlain, err := v.open(src.enableCT)
		if err != nil {
			zeroBytes(newPassCT)
			return err
		}
		defer zeroBytes(enPlain)

		newEnCT, err := v.seal(enPlain)
		if err != nil {
			zeroBytes(newPassCT)
			return err
		}
		dst.enableCT = newEnCT
	}

	if old, exists := v.entries[dstID]; exists {
		zeroBytes(old.passCT)
		zeroBytes(old.enableCT)
	}
	v.entries[dstID] = dst
	return nil
}

// Delete removes and zeros an entry from memory.
func (v *Vault) Delete(id string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if entry, ok := v.entries[id]; ok {
		zeroBytes(entry.passCT)
		zeroBytes(entry.enableCT)
		delete(v.entries, id)
	}
}

// HasPassword reports whether an entry has a non-empty password stored.
func (v *Vault) HasPassword(id string) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	entry, ok := v.entries[id]
	return ok && entry.passHas
}

// HasEnablePassword reports whether an entry has an enable password stored.
func (v *Vault) HasEnablePassword(id string) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	entry, ok := v.entries[id]
	return ok && entry.enableHas
}

// Username returns the stored username without decrypting secrets.
func (v *Vault) Username(id string) (string, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	entry, ok := v.entries[id]
	if !ok {
		return "", false
	}
	return entry.username, true
}

// Destroy zeroes out every ciphertext and the ephemeral master key.
func (v *Vault) Destroy() {
	v.mu.Lock()
	defer v.mu.Unlock()
	for id, entry := range v.entries {
		zeroBytes(entry.passCT)
		zeroBytes(entry.enableCT)
		delete(v.entries, id)
	}
	zeroBytes(v.masterKey)
	v.aead = nil
	v.destroyed = true
}

func (v *Vault) seal(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return v.aead.Seal(nonce, nonce, plaintext, nil), nil
}

func (v *Vault) open(ciphertext []byte) ([]byte, error) {
	ns := v.aead.NonceSize()
	if len(ciphertext) < ns {
		return nil, errors.New("bozuk şifreli veri")
	}
	nonce, ct := ciphertext[:ns], ciphertext[ns:]
	return v.aead.Open(nil, nonce, ct, nil)
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
