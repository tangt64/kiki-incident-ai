package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

const sshKeyEnvironment = "INCIDENT_SSH_KEY_ENCRYPTION_KEY"

func sshEncryptionKey() ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(os.Getenv(sshKeyEnvironment))
	if err != nil || len(key) != 32 {
		return nil, errors.New("SSH 개인 키 암호화 설정이 없습니다")
	}
	return key, nil
}

func encryptSSHPrivateKey(host, value string) (string, error) {
	return encryptStoredSecret(host, value)
}

func encryptStoredSecret(host, value string) (string, error) {
	key, err := sshEncryptionKey()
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
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(value), []byte(host))
	return "v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptSSHPrivateKey(host, value string) ([]byte, error) {
	return decryptStoredSecret(host, value)
}

func decryptStoredSecret(host, value string) ([]byte, error) {
	if !strings.HasPrefix(value, "v1:") {
		return nil, errors.New("지원하지 않는 SSH 키 저장 형식")
	}
	key, err := sshEncryptionKey()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "v1:"))
	if err != nil || len(sealed) < gcm.NonceSize() {
		return nil, errors.New("암호화된 SSH 키가 손상됐습니다")
	}
	plain, err := gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], []byte(host))
	if err != nil {
		return nil, errors.New("SSH 키 복호화에 실패했습니다")
	}
	return plain, nil
}

func temporarySSHKey(value []byte) (string, error) {
	f, err := os.CreateTemp("", "incident-ai-ssh-key-*")
	if err != nil {
		return "", err
	}
	defer f.Close()
	if err := protectSSHCredentialFile(f); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	if _, err := f.Write(value); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func (s *sshCredentialStore) loadPrivateKeys() error {
	data, err := os.ReadFile(s.keyPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(data) > 4<<20 {
		return errors.New("SSH 키 저장소가 너무 큽니다")
	}
	if err := json.Unmarshal(data, &s.privateKeys); err != nil {
		return err
	}
	if s.privateKeys == nil {
		s.privateKeys = map[string]string{}
	}
	for host, encrypted := range s.privateKeys {
		plain, err := decryptSSHPrivateKey(host, encrypted)
		if err != nil {
			return fmt.Errorf("%s SSH 키 복호화 실패: %w", host, err)
		}
		signer, err := ssh.ParsePrivateKey(plain)
		if err != nil {
			return fmt.Errorf("%s SSH 키 형식 오류: %w", host, err)
		}
		path, err := temporarySSHKey(plain)
		if err != nil {
			return err
		}
		s.keyFiles[host] = path
		s.keyFingerprints[host] = ssh.FingerprintSHA256(signer.PublicKey())
	}
	return nil
}

func (s *sshCredentialStore) persistPrivateKeys() error {
	if err := os.MkdirAll(filepath.Dir(s.keyPath), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.keyPath), ".ssh-keys-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := protectSSHCredentialFile(f); err != nil {
		f.Close()
		return err
	}
	if err := json.NewEncoder(f).Encode(s.privateKeys); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), s.keyPath)
}

func (s *sshCredentialStore) savePrivateKey(host, value string) (string, error) {
	if len(value) == 0 || len(value) > 32768 {
		return "", errors.New("SSH 개인 키는 1~32768바이트여야 합니다")
	}
	signer, err := ssh.ParsePrivateKey([]byte(value))
	if err != nil {
		return "", errors.New("암호가 없는 유효한 SSH 개인 키 파일을 선택하세요")
	}
	encrypted, err := encryptSSHPrivateKey(host, value)
	if err != nil {
		return "", err
	}
	path, err := temporarySSHKey([]byte(value))
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.privateKeys == nil {
		s.privateKeys = map[string]string{}
	}
	if s.keyFiles == nil {
		s.keyFiles = map[string]string{}
	}
	if s.keyFingerprints == nil {
		s.keyFingerprints = map[string]string{}
	}
	oldCipher, hadOld := s.privateKeys[host]
	s.privateKeys[host] = encrypted
	if err := s.persistPrivateKeys(); err != nil {
		if hadOld {
			s.privateKeys[host] = oldCipher
		} else {
			delete(s.privateKeys, host)
		}
		os.Remove(path)
		return "", err
	}
	oldPath := s.keyFiles[host]
	s.keyFiles[host] = path
	fingerprint := ssh.FingerprintSHA256(signer.PublicKey())
	s.keyFingerprints[host] = fingerprint
	if oldPath != "" {
		os.Remove(oldPath)
	}
	return fingerprint, nil
}

func (s *sshCredentialStore) removePrivateKey(host string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.removePrivateKeyLocked(host)
}

func (s *sshCredentialStore) removePrivateKeyLocked(host string) error {
	old, exists := s.privateKeys[host]
	if !exists {
		return nil
	}
	delete(s.privateKeys, host)
	if err := s.persistPrivateKeys(); err != nil {
		s.privateKeys[host] = old
		return err
	}
	if path := s.keyFiles[host]; path != "" {
		os.Remove(path)
	}
	delete(s.keyFiles, host)
	delete(s.keyFingerprints, host)
	return nil
}
