// Package main demonstrates RSA digital signature functionality
// This file contains HTTP request/response examples showing real-world API usage
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// APIResponse represents a typical JSON API response
type APIResponse struct {
	Status    string      `json:"status"`
	Message   string      `json:"message"`
	Data      interface{} `json:"data,omitempty"`
	Timestamp int64       `json:"timestamp"`
}

// TransactionData represents transaction information in the response
type TransactionData struct {
	ID       string  `json:"id"`
	Amount   float64 `json:"amount"`
	Currency string  `json:"currency"`
	From     string  `json:"from"`
	To       string  `json:"to"`
}

func TestHTTPSignatureVerification(t *testing.T) {
	// Setup: Generate keys for this test
	privateKey, publicKey := generateTestKeys(t)

	// SERVER SIDE: Create signing service (API server has the private key)
	signer, err := NewSigningService(privateKey)
	if err != nil {
		t.Fatalf("Failed to create signing service: %v", err)
	}

	// CLIENT SIDE: Create verification service (client has the public key)
	verifier, err := NewVerificationService(publicKey)
	if err != nil {
		t.Fatalf("Failed to create verification service: %v", err)
	}

	t.Run("APITransactionResponse", func(t *testing.T) {
		// SERVER SIDE: Create a realistic API response
		response := APIResponse{
			Status:    "success",
			Message:   "Transaction completed successfully",
			Timestamp: 1692875400, // August 24, 2023
			Data: TransactionData{
				ID:       "txn_abc123def456",
				Amount:   250.75,
				Currency: "USD",
				From:     "account_sender_789",
				To:       "account_receiver_456",
			},
		}

		// SERVER SIDE: Convert response to JSON (this is what gets sent)
		responseJSON, err := json.Marshal(response)
		if err != nil {
			t.Fatalf("Failed to marshal response: %v", err)
		}

		fmt.Printf("SERVER: Sending API response:\n%s\n\n", string(responseJSON))

		// SERVER SIDE: Sign the response body (returns base64-encoded signature)
		signature, err := signer.Sign(string(responseJSON))
		if err != nil {
			t.Fatalf("Failed to sign response: %v", err)
		}

		fmt.Printf("SERVER: Generated X-Marbles-Signature (base64): %s...\n\n", signature[:50])

		// CLIENT SIDE: Receive response and verify signature
		fmt.Println("CLIENT: Received HTTP response with headers:")
		fmt.Printf("CLIENT: Content-Type: application/json\n")
		fmt.Printf("CLIENT: X-Marbles-Signature (base64): %s...\n\n", signature[:50])

		// CLIENT SIDE: Verify the response integrity
		err = verifier.Verify(string(responseJSON), signature)
		if err != nil {
			t.Errorf("CLIENT: Failed to verify response signature: %v", err)
		} else {
			fmt.Println("CLIENT: ✓ Response signature verified - data is authentic!")

			// CLIENT SIDE: Safe to process the verified response
			var verifiedResponse APIResponse
			json.Unmarshal(responseJSON, &verifiedResponse)
			fmt.Printf("CLIENT: ✓ Processing verified transaction: %s for $%.2f\n",
				verifiedResponse.Data.(map[string]interface{})["id"],
				verifiedResponse.Data.(map[string]interface{})["amount"])
		}
	})

	t.Run("TamperedResponse", func(t *testing.T) {
		// SERVER SIDE: Original response
		originalResponse := APIResponse{
			Status:  "success",
			Message: "Payment of $100.00 processed",
			Data: map[string]interface{}{
				"amount": 100.00,
				"status": "completed",
			},
		}

		responseJSON, _ := json.Marshal(originalResponse)
		signature, _ := signer.Sign(string(responseJSON))

		// ATTACKER: Tries to modify the response (man-in-the-middle attack)
		tamperedResponse := APIResponse{
			Status:  "success",
			Message: "Payment of $999.00 processed", // Amount changed!
			Data: map[string]interface{}{
				"amount": 999.00, // Attacker increased the amount
				"status": "completed",
			},
		}

		tamperedJSON, _ := json.Marshal(tamperedResponse)

		fmt.Printf("ATTACKER: Modified response to show $999 instead of $100\n")
		fmt.Printf("ATTACKER: Trying to use original signature with tampered data\n\n")

		// CLIENT SIDE: Verify tampered response (should fail)
		err = verifier.Verify(string(tamperedJSON), signature)
		if err == nil {
			t.Error("CLIENT: Expected verification to fail for tampered response")
		} else {
			fmt.Println("CLIENT: ✓ Tampering detected! Response rejected.")
			fmt.Println("CLIENT: ✓ Attack prevented - amount manipulation caught!")
		}
	})
}

func TestHTTPServerExample(t *testing.T) {
	// Setup keys
	privateKey, publicKey := generateTestKeys(t)
	signer, _ := NewSigningService(privateKey)
	verifier, _ := NewVerificationService(publicKey)

	// Create a test HTTP server that signs responses
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// SERVER: Create response
		response := APIResponse{
			Status:    "success",
			Message:   "Account balance retrieved",
			Timestamp: 1692875400,
			Data: map[string]interface{}{
				"account_id": "acc_12345",
				"balance":    1250.50,
				"currency":   "USD",
			},
		}

		// SERVER: Marshal response to JSON
		responseJSON, _ := json.Marshal(response)

		// SERVER: Sign the response body (generates base64-encoded signature)
		signature, err := signer.Sign(string(responseJSON))
		if err != nil {
			http.Error(w, "Failed to sign response", http.StatusInternalServerError)
			return
		}

		// SERVER: Set headers and send response with base64 signature
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Marbles-Signature", signature)
		w.WriteHeader(http.StatusOK)
		w.Write(responseJSON)
	}))
	defer server.Close()

	// CLIENT: Make request to the server
	resp, err := http.Get(server.URL + "/account/balance")
	if err != nil {
		t.Fatalf("Failed to make request: %v", err)
	}
	defer resp.Body.Close()

	fmt.Println("=== HTTP Server Example ===")
	fmt.Printf("CLIENT: GET %s/account/balance\n", server.URL)
	fmt.Printf("CLIENT: Response Status: %s\n", resp.Status)
	fmt.Printf("CLIENT: Content-Type: %s\n", resp.Header.Get("Content-Type"))

	// CLIENT: Get signature from header
	signature := resp.Header.Get("X-Marbles-Signature")
	if signature == "" {
		t.Fatal("CLIENT: No X-Marbles-Signature header found")
	}
	fmt.Printf("CLIENT: X-Marbles-Signature (base64): %s...\n\n", signature[:50])

	// CLIENT: Read response body
	responseBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("Failed to read response body: %v", err)
	}
	responseData := string(responseBytes)

	fmt.Printf("CLIENT: Response body:\n%s\n\n", responseData)

	// CLIENT: Verify the signature
	err = verifier.Verify(responseData, signature)
	if err != nil {
		t.Errorf("CLIENT: Signature verification failed: %v", err)
	} else {
		fmt.Println("CLIENT: ✓ Server response signature verified!")
		fmt.Println("CLIENT: ✓ Data integrity confirmed - safe to process")

		// CLIENT: Parse verified JSON response
		var apiResponse APIResponse
		json.Unmarshal([]byte(responseData), &apiResponse)
		balance := apiResponse.Data.(map[string]interface{})["balance"]
		fmt.Printf("CLIENT: ✓ Verified account balance: $%.2f\n", balance)
	}
}

func TestWebhookExample(t *testing.T) {
	// This demonstrates webhook verification - external service sends signed data
	privateKey, publicKey := generateTestKeys(t)

	// WEBHOOK SENDER: External service (like payment processor) has private key
	webhookSigner, _ := NewSigningService(privateKey)

	// WEBHOOK RECEIVER: Our service has the sender's public key
	webhookVerifier, _ := NewVerificationService(publicKey)

	fmt.Println("\n=== Webhook Signature Example ===")

	// WEBHOOK SENDER: Create webhook payload
	webhookPayload := `{
		"event": "payment.completed",
		"payment_id": "pay_1a2b3c4d5e",
		"amount": 49.99,
		"currency": "USD",
		"customer_id": "cust_xyz789",
		"timestamp": "2023-08-24T10:30:00Z",
		"metadata": {
			"order_id": "order_987654",
			"product": "Premium Subscription"
		}
	}`

	fmt.Printf("WEBHOOK SENDER: Sending payment notification:\n%s\n\n", webhookPayload)

	// WEBHOOK SENDER: Sign the payload
	webhookSignature, err := webhookSigner.Sign(webhookPayload)
	if err != nil {
		t.Fatalf("Failed to create webhook signature: %v", err)
	}

	fmt.Printf("WEBHOOK SENDER: X-Marbles-Signature (base64): %s...\n\n", webhookSignature[:50])

	// WEBHOOK RECEIVER: Verify incoming webhook
	fmt.Println("WEBHOOK RECEIVER: Received webhook with signature")

	err = webhookVerifier.Verify(webhookPayload, webhookSignature)
	if err != nil {
		t.Errorf("WEBHOOK RECEIVER: Signature verification failed: %v", err)
	} else {
		fmt.Println("WEBHOOK RECEIVER: ✓ Webhook signature verified!")
		fmt.Println("WEBHOOK RECEIVER: ✓ Payment notification is authentic")
		fmt.Println("WEBHOOK RECEIVER: ✓ Processing payment completion...")

		// Parse and process the verified webhook
		var webhook map[string]interface{}
		json.Unmarshal([]byte(webhookPayload), &webhook)
		fmt.Printf("WEBHOOK RECEIVER: ✓ Confirmed payment: %s for $%.2f\n",
			webhook["payment_id"], webhook["amount"])
	}
}
