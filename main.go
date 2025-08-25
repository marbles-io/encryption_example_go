// Package main demonstrates RSA digital signature functionality
// This example shows how to use separate signing and verification services
// to implement secure message authentication using public-key cryptography.
package main

import (
	"fmt"
	"os"
)

func main() {
	// SENDER SIDE: Load private key and create signing service
	privateKeyPEM, err := os.ReadFile("private_key.pem")
	if err != nil {
		fmt.Printf("Error reading private key: %v\n", err)
		return
	}

	signer, err := NewSigningService(privateKeyPEM)
	if err != nil {
		fmt.Printf("Error creating signing service: %v\n", err)
		return
	}

	// SENDER SIDE: Sign the message
	message := "Important data that must not be tampered with"
	signature, err := signer.Sign(message)
	if err != nil {
		fmt.Printf("Error signing message: %v\n", err)
		return
	}

	fmt.Printf("SENDER: Message: %s\n", message)
	fmt.Printf("SENDER: Signature: %s\n", signature)

	// RECEIVER SIDE: Load public key and create verification service
	publicKeyPEM, err := os.ReadFile("public_key.pem")
	if err != nil {
		fmt.Printf("Error reading public key: %v\n", err)
		return
	}

	verifier, err := NewVerificationService(publicKeyPEM)
	if err != nil {
		fmt.Printf("Error creating verification service: %v\n", err)
		return
	}

	// RECEIVER SIDE: Verify the signature
	err = verifier.Verify(message, signature)
	if err != nil {
		fmt.Printf("RECEIVER: Verification failed: %v\n", err)
	} else {
		fmt.Println("RECEIVER: ✓ Signature verified successfully!")
	}
}
