// Package main demonstrates RSA digital signature functionality
// This file contains comprehensive tests for the signing and verification services
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"testing"
)

func TestBasicFunctionality(t *testing.T) {
	privateKey, publicKey := generateTestKeys(t)

	signer, err := NewSigningService(privateKey)
	if err != nil {
		t.Fatalf("Failed to create signing service: %v", err)
	}

	verifier, err := NewVerificationService(publicKey)
	if err != nil {
		t.Fatalf("Failed to create verification service: %v", err)
	}

	t.Run("ValidSignature", func(t *testing.T) {
		message := "Hello, this is a test message!"

		signature, err := signer.Sign(message)
		if err != nil {
			t.Fatalf("Failed to sign message: %v", err)
		}

		err = verifier.Verify(message, signature)
		if err != nil {
			t.Errorf("Failed to verify valid signature: %v", err)
		}
	})

	t.Run("TamperedMessage", func(t *testing.T) {
		originalMessage := "Transfer $100"
		tamperedMessage := "Transfer $999"

		signature, err := signer.Sign(originalMessage)
		if err != nil {
			t.Fatalf("Failed to sign message: %v", err)
		}

		err = verifier.Verify(tamperedMessage, signature)
		if err == nil {
			t.Error("Expected verification to fail for tampered message")
		}
	})

	t.Run("InvalidSignature", func(t *testing.T) {
		message := "Test message"
		invalidSignature := "invalid-signature-base64"

		err := verifier.Verify(message, invalidSignature)
		if err == nil {
			t.Error("Expected verification to fail for invalid signature")
		}
	})
}

func TestReceiverScenario(t *testing.T) {
	// This test demonstrates the real-world scenario:
	// Receiver gets a message + signature and verifies using only the public key

	privateKey, publicKey := generateTestKeys(t)

	// SENDER SIDE: Sign a message (receiver never sees this part)
	signer, err := NewSigningService(privateKey)
	if err != nil {
		t.Fatalf("Failed to create signer: %v", err)
	}

	message := "Important financial transaction: Transfer $500 to Account-123"
	signature, err := signer.Sign(message)
	if err != nil {
		t.Fatalf("Failed to generate signature: %v", err)
	}

	// RECEIVER SIDE: Only has message, signature, and public key
	fmt.Printf("RECEIVER: Received message: %s\n", message)
	fmt.Printf("RECEIVER: Received signature: %.50s...\n", signature) // Truncate for readability

	verifier, err := NewVerificationService(publicKey)
	if err != nil {
		t.Fatalf("Failed to create verifier: %v", err)
	}

	// Verify authenticity
	err = verifier.Verify(message, signature)
	if err != nil {
		t.Errorf("Failed to verify signature: %v", err)
	} else {
		fmt.Println("RECEIVER: ✓ Message authenticity confirmed!")
	}

	// Test tampering detection
	tamperedMessage := "Important financial transaction: Transfer $999 to Account-123"
	err = verifier.Verify(tamperedMessage, signature)
	if err == nil {
		t.Error("Expected verification to fail for tampered message")
	} else {
		fmt.Println("RECEIVER: ✓ Detected attempt to modify transaction amount!")
	}
}

func generateTestKeys(t *testing.T) (privateKeyPEM, publicKeyPEM []byte) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	privateKeyBytes := x509.MarshalPKCS1PrivateKey(key)
	privateKeyPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: privateKeyBytes,
	})

	publicKeyBytes, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("Failed to marshal public key: %v", err)
	}

	publicKeyPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: publicKeyBytes,
	})

	return privateKeyPEM, publicKeyPEM
}
