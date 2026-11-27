#!/usr/bin/env bash
# ==============================================================================
# Laboratory Work No. 5: PKI & Digital Signature (DSA/RSA)
# Student: Șoimu Ionuț, FAF-243
# ==============================================================================
set -euo pipefail

cd "$(dirname "$0")"

CONFIG="openssl.cnf"

# Terminal formatting
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m'

log()  { echo -e "${BLUE}==>${NC} ${BOLD}$1${NC}"; }
ok()   { echo -e "  ${GREEN}✔${NC} $1"; }
fail() { echo -e "  ${RED}✘${NC} $1"; }

init_ca() {
    log "Step 1: Initializing Root CA"

    # Reset existing files with write permission
    chmod -R u+w ca users docs 2>/dev/null || true
    rm -rf ca users docs 2>/dev/null || true

    mkdir -p ca/{certs,crl,newcerts,private} users docs
    chmod 700 ca/private

    touch ca/index.txt
    echo 1000 > ca/serial
    echo 1000 > ca/crlnumber

    # Generate 4096-bit Root CA private key
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out ca/private/ca.key
    chmod 400 ca/private/ca.key

    # Self-signed Root CA certificate valid for 10 years (3650 days)
    openssl req -config "$CONFIG" \
        -key ca/private/ca.key \
        -new -x509 -days 3650 -sha256 \
        -extensions v3_ca \
        -out ca/certs/ca.crt \
        -subj "/C=MD/ST=Chisinau/L=Chisinau/O=UTM FCIM/OU=FAF/CN=UTM FAF Internal Root CA/emailAddress=ca@faf.utm.md"
    chmod 444 ca/certs/ca.crt

    ok "Root CA initialized (RSA 4096-bit, 10-year validity)"
    openssl x509 -in ca/certs/ca.crt -noout -subject -dates | sed 's/^/    /'
}

issue_user() {
    local name="${1:-soimu_ionut}"
    local cn="${2:-Șoimu Ionuț}"
    local email="${3:-ionut.soimu@isa.utm.md}"

    log "Step 2: Issuing certificate for $cn ($name)"

    chmod u+w users/"${name}".* 2>/dev/null || true
    rm -f "users/${name}.key" "users/${name}.csr" "users/${name}.crt" "users/${name}_pub.pem" 2>/dev/null || true

    # Generate 2048-bit user key and CSR
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "users/${name}.key"
    chmod 400 "users/${name}.key"

    openssl req -new -key "users/${name}.key" -out "users/${name}.csr" \
        -subj "/C=MD/ST=Chisinau/O=UTM FCIM/OU=FAF-243/CN=${cn}/emailAddress=${email}"

    # Sign with Root CA (365 days)
    openssl ca -config "$CONFIG" -batch -notext \
        -extensions usr_cert -days 365 \
        -in "users/${name}.csr" \
        -out "users/${name}.crt" > /dev/null 2>&1
    chmod 444 "users/${name}.crt"

    # Export public key for verification
    openssl x509 -in "users/${name}.crt" -pubkey -noout > "users/${name}_pub.pem"

    ok "Certificate issued (RSA 2048-bit, 365 days): users/${name}.crt"
    openssl verify -CAfile ca/certs/ca.crt "users/${name}.crt" | sed 's/^/    /'
}

sign_doc() {
    local name="${1:-soimu_ionut}"
    local doc="${2:-docs/contract_faf243.txt}"
    local sig="${doc}.sig"

    log "Step 3: Signing document with RSA-SHA256"

    mkdir -p docs
    if [ ! -f "$doc" ]; then
        echo "ACORD DE CONFIDENTIALITATE SI INTEGRITATE A DATELOR" > "$doc"
        echo "Student: Soimu Ionut, Grupa: FAF-243, FCIM UTM" >> "$doc"
        echo "Document semnat electronic utilizand infrastructura interna PKI." >> "$doc"
        echo "Data emiterii: $(date -u +"%Y-%m-%d %H:%M:%SZ")" >> "$doc"
    fi

    rm -f "$sig" 2>/dev/null || true
    openssl dgst -sha256 -sign "users/${name}.key" -out "$sig" "$doc"

    ok "Signature created: $sig ($(wc -c < "$sig") bytes)"
}

verify_sig() {
    local name="${1:-soimu_ionut}"
    local doc="${2:-docs/contract_faf243.txt}"
    local sig="${doc}.sig"

    log "Step 4: Verifying signature & testing tamper attack"

    # 1. Verify authentic signature
    if openssl dgst -sha256 -verify "users/${name}_pub.pem" -signature "$sig" "$doc" > /dev/null 2>&1; then
        ok "Signature verification passed: payload is authentic"
    else
        fail "Signature verification failed"
        return 1
    fi

    # 2. Verify certificate chain
    if openssl verify -CAfile ca/certs/ca.crt "users/${name}.crt" > /dev/null 2>&1; then
        ok "Certificate chain valid (trusted by Root CA)"
    fi

    # 3. Tamper test: modify payload and verify that OpenSSL rejects it
    local tampered="${doc}.tampered"
    cat "$doc" > "$tampered"
    echo "MALICIOUS ALTERATION" >> "$tampered"

    if openssl dgst -sha256 -verify "users/${name}_pub.pem" -signature "$sig" "$tampered" > /dev/null 2>&1; then
        fail "Tamper detection failed: altered file was accepted"
    else
        ok "Tamper attack detected: modified document rejected by OpenSSL"
    fi
    rm -f "$tampered"
}

revoke_user() {
    local name="${1:-alice_smith}"

    log "Step 5: Revoking certificate & verifying CRL"

    openssl ca -config "$CONFIG" -batch -revoke "users/${name}.crt" > /dev/null 2>&1
    ok "Certificate marked as revoked in ca/index.txt"

    chmod u+w ca/crl/* 2>/dev/null || true
    openssl ca -config "$CONFIG" -gencrl -out ca/crl/ca.crl > /dev/null 2>&1
    ok "CRL generated: ca/crl/ca.crl"

    # Test active user passes CRL
    if openssl verify -CAfile ca/certs/ca.crt -CRLfile ca/crl/ca.crl -crl_check users/soimu_ionut.crt > /dev/null 2>&1; then
        ok "Active certificate (soimu_ionut.crt): VALID"
    fi

    # Test revoked user is rejected
    set +e
    out=$(openssl verify -CAfile ca/certs/ca.crt -CRLfile ca/crl/ca.crl -crl_check "users/${name}.crt" 2>&1)
    set -e

    if echo "$out" | grep -q "certificate revoked"; then
        ok "Revocation enforced: $name.crt rejected (error 23: certificate revoked)"
    else
        fail "Revocation enforcement failed"
    fi
}

run_all() {
    init_ca
    issue_user "soimu_ionut" "Șoimu Ionuț" "ionut.soimu@isa.utm.md"
    issue_user "alice_smith" "Alice Smith" "alice@faf.utm.md"
    sign_doc "soimu_ionut" "docs/contract_faf243.txt"
    verify_sig "soimu_ionut" "docs/contract_faf243.txt"
    revoke_user "alice_smith"
    echo -e "\n${GREEN}${BOLD}Done. All stages completed successfully.${NC}"
}

case "${1:-all}" in
    init)   init_ca ;;
    issue)  issue_user "${2:-soimu_ionut}" "${3:-Șoimu Ionuț}" "${4:-ionut.soimu@isa.utm.md}" ;;
    sign)   sign_doc "${2:-soimu_ionut}" "${3:-docs/contract_faf243.txt}" ;;
    verify) verify_sig "${2:-soimu_ionut}" "${3:-docs/contract_faf243.txt}" ;;
    revoke) revoke_user "${2:-alice_smith}" ;;
    all)    run_all ;;
    *)      echo "Usage: $0 {init|issue|sign|verify|revoke|all}" ;;
esac
