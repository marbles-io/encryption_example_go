// Package main demonstrates RSA digital signature functionality
// This file contains the VerificationService for verifying digital signatures
package main

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// VerificationService handles signature verification using a public key.
// This service should be used by entities that need to verify signatures (receivers).
// It only requires access to the public key, never the private key.
type VerificationService struct {
	publicKey *rsa.PublicKey
}

// NewVerificationService creates a verification service with the given public key
func NewVerificationService(publicKeyPEM []byte) (*VerificationService, error) {
	publicKey, err := parsePublicKey(publicKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	return &VerificationService{
		publicKey: publicKey,
	}, nil
}

// Verify checks if the signature is valid for the given message
func (v *VerificationService) Verify(message, signatureBase64 string) error {
	signature, err := base64.StdEncoding.DecodeString(signatureBase64)
	if err != nil {
		return fmt.Errorf("failed to decode signature: %w", err)
	}

	hashed := sha256.Sum256([]byte(message))

	err = rsa.VerifyPKCS1v15(v.publicKey, crypto.SHA256, hashed[:], signature)
	if err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}

	return nil
}
