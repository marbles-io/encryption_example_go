# Digital Signature Example

A comprehensive Go implementation demonstrating RSA digital signatures for secure message authentication and integrity verification.

## Overview

This example demonstrates how to implement digital signatures using RSA public-key cryptography, showcasing the separation of concerns between message signing (private key operations) and signature verification (public key operations).

### Key Features

- **Separate Services**: Clear separation between signing and verification responsibilities
- **Security Best Practices**: Private keys only accessible to signing service
- **Real-world Architecture**: Demonstrates typical sender/receiver scenarios  
- **Comprehensive Testing**: Full test coverage with practical examples
- **Production Ready**: Handles both PKCS#1 and PKCS#8 key formats

## Architecture

### Services

- **`SigningService`**: Handles message signing using private keys (sender-side)
- **`VerificationService`**: Handles signature verification using public keys (receiver-side)
- **Key Utilities**: Common functions for parsing RSA keys in PEM format

### Security Model

```
SENDER SIDE                    RECEIVER SIDE
┌─────────────────┐           ┌─────────────────┐
│  Private Key    │           │  Public Key     │
│  ↓              │           │  ↓              │
│  SigningService │  ────────►│ VerificationSvc │
│  ↓              │  Message  │  ↓              │
│  Digital        │    +      │  Verify         │
│  Signature      │ Signature │  Authenticity   │
└─────────────────┘           └─────────────────┘
```

## Prerequisites

- Go 1.25 or later
- OpenSSL (for key generation)

## Quick Start

### 1. Generate RSA Keys

```bash
# Generate 2048-bit private key
openssl genrsa -out private_key.pem 2048

# Extract corresponding public key  
openssl rsa -in private_key.pem -pubout -out public_key.pem
```

### 2. Run the Example

```bash
go run .
```

Expected output:
```
SENDER: Message: Important data that must not be tampered with
SENDER: Signature: tcPDE9BnxCtY0Mq6jd9CicExHexRJBrWRVQiO9IDIlJW...
RECEIVER: ✓ Signature verified successfully!
```

### 3. Run Tests

```bash
go test -v
```

## Usage Examples

### Creating a Signing Service (Sender)

```go
// Load private key
privateKeyPEM, err := os.ReadFile("private_key.pem")
if err != nil {
    return err
}

// Create signing service
signer, err := NewSigningService(privateKeyPEM)
if err != nil {
    return err
}

// Sign a message
message := "Important transaction data"
signature, err := signer.Sign(message)
if err != nil {
    return err
}

fmt.Printf("Signature: %s\n", signature)
```

### Creating a Verification Service (Receiver)

```go
// Load public key
publicKeyPEM, err := os.ReadFile("public_key.pem")
if err != nil {
    return err
}

// Create verification service
verifier, err := NewVerificationService(publicKeyPEM)
if err != nil {
    return err
}

// Verify received message and signature
err = verifier.Verify(message, signature)
if err != nil {
    fmt.Printf("Verification failed: %v\n", err)
} else {
    fmt.Println("✓ Signature verified - message is authentic!")
}
```

## API Reference

### SigningService

#### `NewSigningService(privateKeyPEM []byte) (*SigningService, error)`
Creates a new signing service with the provided RSA private key in PEM format.

#### `Sign(message string) (string, error)`
Creates a digital signature for the given message. Returns a base64-encoded signature.

### VerificationService

#### `NewVerificationService(publicKeyPEM []byte) (*VerificationService, error)`
Creates a new verification service with the provided RSA public key in PEM format.

#### `Verify(message, signatureBase64 string) error`
Verifies that the signature is valid for the given message. Returns nil if valid, error if invalid.

## Security Features

### Cryptographic Details
- **Algorithm**: RSA with PKCS#1 v1.5 padding
- **Hash Function**: SHA-256
- **Key Size**: 2048 bits (configurable via key generation)
- **Encoding**: Base64 for signature transport

### Key Format Support
- **PKCS#1**: Traditional RSA private key format
- **PKCS#8**: Modern encrypted private key format
- **PKIX**: Standard public key format

### Security Best Practices
- Private keys never exposed to verification logic
- Separate services enforce principle of least privilege
- Comprehensive error handling for all cryptographic operations
- Memory-safe key parsing with proper validation

## Error Handling

The library provides detailed error messages for common failure scenarios:

- **Invalid PEM Format**: Clear indication when key files are malformed
- **Key Type Mismatch**: Specific errors for non-RSA keys
- **Signature Verification Failures**: Distinguishes between format errors and authenticity failures
- **File I/O Errors**: Proper error propagation for missing or unreadable key files

## Use Cases

### HTTP API Response Signing

The `http_example_test.go` file demonstrates real-world HTTP scenarios:

```go
// SERVER: Sign JSON response (signature is automatically base64-encoded)
responseJSON, _ := json.Marshal(apiResponse)
signature, _ := signer.Sign(string(responseJSON))

// SERVER: Send response with base64 signature in header
w.Header().Set("X-Marbles-Signature", signature) // Base64-encoded signature
w.Write(responseJSON)

// CLIENT: Verify response integrity using base64 signature from header
signature := resp.Header.Get("X-Marbles-Signature")
err := verifier.Verify(responseBody, signature)
// Confirms response wasn't tampered with
```

### Webhook Verification

```go
// WEBHOOK SENDER: External payment processor
webhookPayload := `{"event": "payment.completed", "amount": 49.99}`
signature, _ := webhookSigner.Sign(webhookPayload)

// WEBHOOK RECEIVER: Your service verifies authenticity
err := webhookVerifier.Verify(webhookPayload, signature)
// Ensures webhook is from legitimate sender
```

### Financial Transactions
```go
transaction := "Transfer $500 from Account-A to Account-B"
signature, _ := signer.Sign(transaction)

// Later, receiver verifies:
err := verifier.Verify(transaction, signature)
// Detects any tampering with transaction details
```

### Document Authenticity
```go
document := "Contract terms and conditions..."
signature, _ := signer.Sign(document)

// Document recipient can verify authenticity:
err := verifier.Verify(document, signature)
// Confirms document hasn't been modified
```

## Testing

The test suite includes:

- **Basic Functionality Tests**: Core signing and verification operations
- **Security Tests**: Tampering detection and invalid signature rejection  
- **Real-world Scenarios**: Practical sender/receiver examples
- **HTTP API Examples**: Complete request/response signing with `X-Marbles-Signature` header
- **Webhook Verification**: External service integration examples
- **Error Handling**: Comprehensive error condition testing

### Running Tests

```bash
# Run all tests
go test -v

# Run with coverage
go test -cover

# Run specific test suites
go test -v -run TestBasic           # Basic functionality
go test -v -run TestReceiver        # Receiver scenarios  
go test -v -run TestHTTP            # HTTP API examples
go test -v -run TestWebhook         # Webhook examples
```

## Project Structure

```
digital-signature-example/
├── README.md                    # This documentation
├── go.mod                      # Go module definition
├── main.go                     # Example application
├── signing_service.go          # Private key operations
├── verification_service.go     # Public key operations
├── key_utils.go               # Key parsing utilities
├── main_test.go               # Comprehensive test suite
├── http_example_test.go       # HTTP API & webhook examples
├── private_key.pem            # RSA private key (sender)
└── public_key.pem             # RSA public key (receiver)
```

## Contributing

This example follows Go best practices:

- Clear separation of concerns
- Comprehensive documentation
- Extensive test coverage
- Proper error handling
- Security-first design

## License

This example is provided for educational and demonstration purposes.

---

**Note**: This is a demonstration project. For production use, consider additional security measures such as key management systems, hardware security modules (HSMs), and secure key storage solutions.
