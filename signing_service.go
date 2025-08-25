// Package main demonstrates RSA digital signature functionality
// This file contains the SigningService for creating digital signatures
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// SigningService handles message signing using a private key.
// This service should only be used by entities that own the private key (senders).
type SigningService struct {
	privateKey *rsa.PrivateKey
}

// NewSigningService creates a signing service with the given private key
func NewSigningService(privateKeyPEM []byte) (*SigningService, error) {
	privateKey, err := parsePrivateKey(privateKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	return &SigningService{
		privateKey: privateKey,
	}, nil
}

// Sign creates a digital signature for the given message
func (s *SigningService) Sign(message string) (string, error) {
	hashed := sha256.Sum256([]byte(message))

	signature, err := rsa.SignPKCS1v15(rand.Reader, s.privateKey, crypto.SHA256, hashed[:])
	if err != nil {
		return "", fmt.Errorf("failed to sign message: %w", err)
	}

	return base64.StdEncoding.EncodeToString(signature), nil
}
