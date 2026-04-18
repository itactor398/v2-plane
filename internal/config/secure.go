package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

const encryptedSecretPrefix = "enc:v1:"

func normalizeSensitiveConfig(cfg *Config) error {
	if cfg == nil {
		return nil
	}

	if strings.TrimSpace(cfg.Auth.LocalAdmin.PasswordHash) == "" && strings.TrimSpace(cfg.Auth.LocalAdmin.Password) != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(cfg.Auth.LocalAdmin.Password), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		cfg.Auth.LocalAdmin.PasswordHash = string(hash)
	}
	cfg.Auth.LocalAdmin.Password = ""

	if err := encryptConfigSecret(&cfg.Database.Password, &cfg.Database.PasswordEncrypted); err != nil {
		return err
	}
	if err := encryptConfigSecret(&cfg.Auth.LDAP.BindPassword, &cfg.Auth.LDAP.BindPasswordEncrypted); err != nil {
		return err
	}
	if err := encryptConfigSecret(&cfg.Auth.OIDC.ClientSecret, &cfg.Auth.OIDC.ClientSecretEncrypted); err != nil {
		return err
	}
	return nil
}

func decryptSecrets(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	if err := decryptConfigSecret(&cfg.Database.Password, cfg.Database.PasswordEncrypted); err != nil {
		return err
	}
	if err := decryptConfigSecret(&cfg.Auth.LDAP.BindPassword, cfg.Auth.LDAP.BindPasswordEncrypted); err != nil {
		return err
	}
	if err := decryptConfigSecret(&cfg.Auth.OIDC.ClientSecret, cfg.Auth.OIDC.ClientSecretEncrypted); err != nil {
		return err
	}
	return nil
}

func encryptConfigSecret(plain *string, encrypted *string) error {
	if plain == nil || encrypted == nil {
		return nil
	}
	if strings.TrimSpace(*plain) == "" {
		return nil
	}
	key := secretMasterKey()
	if len(key) == 0 {
		return nil
	}
	ciphertext, err := encryptSecret(key, *plain)
	if err != nil {
		return err
	}
	*encrypted = ciphertext
	*plain = ""
	return nil
}

func decryptConfigSecret(target *string, encrypted string) error {
	if target == nil || strings.TrimSpace(*target) != "" || strings.TrimSpace(encrypted) == "" {
		return nil
	}
	key := secretMasterKey()
	if len(key) == 0 {
		return fmt.Errorf("encrypted secrets present but V2_PLANE_SECRET_KEY is not set")
	}
	plain, err := decryptSecret(key, encrypted)
	if err != nil {
		return err
	}
	*target = plain
	return nil
}

func secretMasterKey() []byte {
	raw := strings.TrimSpace(os.Getenv("V2_PLANE_SECRET_KEY"))
	if raw == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}

func encryptSecret(key []byte, plain string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	payload := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return encryptedSecretPrefix + base64.StdEncoding.EncodeToString(payload), nil
}

func decryptSecret(key []byte, encrypted string) (string, error) {
	value := strings.TrimSpace(encrypted)
	if !strings.HasPrefix(value, encryptedSecretPrefix) {
		return "", fmt.Errorf("unsupported encrypted secret format")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, encryptedSecretPrefix))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", fmt.Errorf("encrypted secret payload too short")
	}
	nonce := raw[:gcm.NonceSize()]
	ciphertext := raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}
