package vault

import (
	"bytes"
	"testing"
)

func TestVaultEncryptDecryptCloneDestroy(t *testing.T) {
	v, err := New()
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	err = v.Store("sw-1", Credentials{
		Username:       "admin",
		Password:       "SuperSecret123!",
		EnablePassword: "Enable456!",
	})
	if err != nil {
		t.Fatalf("Store() failed: %v", err)
	}

	// Verify ciphertext is not plaintext
	v.mu.RLock()
	entry := v.entries["sw-1"]
	ct1 := append([]byte(nil), entry.passCT...)
	v.mu.RUnlock()
	if bytes.Contains(ct1, []byte("SuperSecret123!")) {
		t.Fatal("password stored in plaintext inside vault!")
	}

	// Decrypt and verify wipe
	creds, wipe, err := v.Decrypt("sw-1")
	if err != nil {
		t.Fatalf("Decrypt() failed: %v", err)
	}
	if creds.Username != "admin" || creds.Password != "SuperSecret123!" || creds.EnablePassword != "Enable456!" {
		t.Fatalf("unexpected creds: %+v", creds)
	}
	wipe()

	// Clone must re-encrypt with a fresh nonce
	if err := v.Clone("sw-1", "sw-2"); err != nil {
		t.Fatalf("Clone() failed: %v", err)
	}
	v.mu.RLock()
	ct2 := append([]byte(nil), v.entries["sw-2"].passCT...)
	v.mu.RUnlock()
	if bytes.Equal(ct1, ct2) {
		t.Fatal("Clone() reused the same nonce/ciphertext!")
	}

	creds2, wipe2, err := v.Decrypt("sw-2")
	if err != nil {
		t.Fatalf("Decrypt(sw-2) failed: %v", err)
	}
	defer wipe2()
	if creds2.Password != "SuperSecret123!" || creds2.EnablePassword != "Enable456!" {
		t.Fatalf("unexpected cloned creds: %+v", creds2)
	}

	// Update only username, keep password
	if err := v.Update("sw-2", "netops", "", "", false, false); err != nil {
		t.Fatalf("Update() failed: %v", err)
	}
	creds3, wipe3, err := v.Decrypt("sw-2")
	if err != nil {
		t.Fatalf("Decrypt after Update failed: %v", err)
	}
	defer wipe3()
	if creds3.Username != "netops" || creds3.Password != "SuperSecret123!" {
		t.Fatalf("unexpected updated creds: %+v", creds3)
	}

	// Destroy wipes everything
	v.Destroy()
	if _, _, err := v.Decrypt("sw-1"); err != ErrDestroyed {
		t.Fatalf("expected ErrDestroyed, got %v", err)
	}
	for i, b := range v.masterKey {
		if b != 0 {
			t.Fatalf("masterKey byte %d not zeroed after Destroy()", i)
		}
	}
}
