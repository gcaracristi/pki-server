#!/bin/bash
set -euo pipefail
IFS=$'\n\t'

# Function to display repository tree structure
list_repositories() 
{
    if [ ! -d "pki" ]; then
        echo "No repositories found. Create one first with option 1."
        return
    fi
    
    echo "--------------------------------------------------------------"
    echo "Available Repositories:"
    echo "--------------------------------------------------------------"
    
    if [ -z "$(ls -A pki)" ]; then
        echo "  (empty)"
    else
        tree pki 2>/dev/null || find pki -type d | sort | sed 's|[^/]*/| |g'
    fi
    echo "--------------------------------------------------------------"
}

# Function to find a workspace by name
find_workspace() 
{
    local name="$1"
    
    if [ ! -d "pki" ]; then
        echo ""
        return
    fi
    # Search everywhere under pki
    workspace_path=$(find pki -type d -name "$name" 2>/dev/null | head -n 1)
    echo "$workspace_path"
}

# Input name validation function
validate_name() 
{
    local name="$1"
    if [[ "$name" =~ [^a-zA-Z0-9_-] ]]; then
        echo "Error: Name '$name' contains invalid characters."
        echo "Use only letters, numbers, hyphens (-), and underscores (_)."
        return 1
    fi
    if [ -z "$name" ]; then
        echo "Error: Name cannot be empty."
        return 1
    fi
    return 0
}

# Input number validation function
validate_number() 
{
    local number="$1"
    if ! [[ "$number" =~ ^[0-9]+$ ]]; then
        echo "Error: '$number' is not a valid number."
        return 1
    fi
    if [ -z "$number" ]; then
        echo "Error: Number cannot be empty."
        return 1
    fi
    return 0
}

get_workspace_type() 
{
    local workspace_path="$1"
    if [ -d "$workspace_path/rootca" ]; then
        echo "rootca"
    elif [ -d "$workspace_path/interca" ]; then
        echo "interca"
    else
        echo "entity"
    fi
}

is_ca_workspace() 
{
    local workspace_path="$1"
    local type
    type=$(get_workspace_type "$workspace_path")
    [ "$type" = "rootca" ] || [ "$type" = "interca" ]
}

get_parent_workspace() 
{
    local workspace_path="$1"
    local parent_dir
    parent_dir=$(dirname "$workspace_path")
    if [ "$(basename "$parent_dir")" = "sons" ]; then
        echo "$(dirname "$parent_dir")"
    else
        echo ""
    fi
}

get_issuer_workspace() 
{
    local workspace_path="$1"
    local workspace_type
    workspace_type=$(get_workspace_type "$workspace_path")

    if [ "$workspace_type" = "rootca" ]; then
        echo "$workspace_path"
    else
        get_parent_workspace "$workspace_path"
    fi
}

find_all_ca_workspaces() 
{
    if [ ! -d "pki" ]; then
        return
    fi
    # Find all workspaces and check if they're CAs
    while IFS= read -r dir; do
        if [ -n "$dir" ] && is_ca_workspace "$dir"; then
            echo "$dir"
        fi
    done < <(find pki -maxdepth 4 -type d 2>/dev/null | sort)
}

# Initialize CRL tracking files (index.txt, serial, crlnumber)
initialize_crl_files() 
{
    local certs_folder="$1"
    
    if [ ! -d "$certs_folder" ]; then
        echo "Error: Folder $certs_folder does not exist."
        return 1
    fi
    
    # Create index.txt if not exists
    if [ ! -f "$certs_folder/index.txt" ]; then
        touch "$certs_folder/index.txt"
        echo "Created index.txt"
    fi
    
    # Create serial if not exists (start at 1000)
    if [ ! -f "$certs_folder/serial" ]; then
        echo "1000" > "$certs_folder/serial"
        echo "Created serial (starting at 1000)"
    fi
    
    # Create crlnumber if not exists (start at 1000)
    if [ ! -f "$certs_folder/crlnumber" ]; then
        echo "1000" > "$certs_folder/crlnumber"
        echo "Created crlnumber (starting at 1000)"
    fi
}

# Update index.txt when a certificate is signed
update_index_on_cert_signing() 
{
    local cert_path="$1"
    local certs_folder="$(dirname "$cert_path")"
    local workspace_path="$(dirname "$certs_folder")"
    local issuer_workspace
    issuer_workspace=$(get_issuer_workspace "$workspace_path")

    if [ -z "$issuer_workspace" ]; then
        echo "Error: Unable to determine issuer CA workspace for $workspace_path"
        return 1
    fi

    local index_file="$issuer_workspace/certs/index.txt"
    if [ ! -f "$index_file" ]; then
        echo "Warning: index.txt not found in issuer CA folder. Initializing CRL files..."
        initialize_crl_files "$issuer_workspace/certs"
    fi

    # Get certificate details
    local serial
    serial=$(openssl x509 -in "$cert_path" -noout -serial | cut -d= -f2)
    local expiry_date
    expiry_date=$(openssl x509 -in "$cert_path" -noout -enddate | cut -d= -f2)
    local expiry_formatted
    expiry_formatted=$(date -d "$expiry_date" +%y%m%d%H%M%SZ 2>/dev/null)

    if [ -z "$expiry_formatted" ]; then
        echo "Error: Failed to parse expiry date '$expiry_date' for certificate $cert_path"
        return 1
    fi

    local cert_filename
    cert_filename=$(basename "$cert_path")
    local subject
    subject=$(openssl x509 -in "$cert_path" -noout -subject | sed 's/^subject= //')

    # Add to issuer CA index.txt: V=valid, expiry_date, revocation_date empty, serial, filename, subject
    echo -e "V\t$expiry_formatted\t\t$serial\t$cert_filename\t$subject" >> "$index_file"
    echo "Certificate $serial added to index.txt of issuer CA: $index_file"
}

# Revoke a certificate
revoke_certificate() 
{
    local cert_name="$1"
    local workspace_path="$2"
    local reason="${3:-unspecified}"
    
    local cert_file="$workspace_path/certs/$cert_name.crt"
    local workspace_type
    workspace_type=$(get_workspace_type "$workspace_path")
    local index_file
    
    if [ "$workspace_type" = "rootca" ]; then
        index_file="$workspace_path/certs/index.txt"
    else
        local issuer_workspace
        issuer_workspace=$(get_parent_workspace "$workspace_path")
        if [ -z "$issuer_workspace" ]; then
            echo "Error: Unable to determine issuer CA for $workspace_path"
            return 1
        fi
        index_file="$issuer_workspace/certs/index.txt"
    fi
    
    if [ ! -f "$cert_file" ]; then
        echo "Error: Certificate $cert_file not found."
        return 1
    fi
    
    if [ ! -f "$index_file" ]; then
        echo "Error: index.txt not found in issuer CA folder: $index_file"
        return 1
    fi
    
    # Get serial and current date
    local serial=$(openssl x509 -in "$cert_file" -noout -serial | cut -d= -f2)
    local revoke_date=$(date +%y%m%d%H%M%SZ)
    
    # Update index.txt: change V (valid) to R (revoked)
    # Format: R=revoked, expiry_date, revoke_date,reason, serial, filename, subject
    sed -i "s|^V\t\([^\t]*\)\t\t$serial\t\([^\t]*\)\t\(.*\)|R\t\1\t$revoke_date,$reason\t$serial\t\2\t\3|" "$index_file"
 
    if ! grep -q "^R.*$serial" "$index_file"; then
        echo "ERROR: Certificate serial $serial was not revoked"
        exit 1
    fi

    echo "Certificate $serial revoked with reason: $reason"
}

# Get revoked certificates
get_revoked_certificates() 
{
    local certs_folder="$1"
    local index_file="$certs_folder/index.txt"
    
    if [ ! -f "$index_file" ]; then
        echo "No revoked certificates (index.txt not found)"
        return 0
    fi
    
    echo "--------------------------------------------------------------"
    echo "Revoked Certificates:"
    echo "--------------------------------------------------------------"
    
    grep "^R" "$index_file" | while IFS=$'\t' read -r status expiry revoke_info serial unknown; do
        local revoke_date=$(echo "$revoke_info" | cut -d',' -f1)
        local reason_code=$(echo "$revoke_info" | cut -d',' -f2)
        
        local reason_text="unspecified"
        case "$reason_code" in
            1) reason_text="keyCompromise" ;;
            2) reason_text="CACompromise" ;;
            3) reason_text="affiliationChanged" ;;
            4) reason_text="superseded" ;;
            5) reason_text="cessationOfOperation" ;;
            6) reason_text="certificateHold" ;;
            8) reason_text="removeFromCRL" ;;
            10) reason_text="aACompromise" ;;
        esac
        
        echo "Serial: $serial"
        echo "  Revoke Date: $revoke_date"
        echo "  Reason: $reason_text"
        echo ""
    done
    
    echo "--------------------------------------------------------------"
}

echo "SELF-SIGNED PKI MANAGER"
echo "--------------------------------------------------------------"
echo "1. Create new Repository"
echo "2. Generate Private and Public Keys"
echo "3. Create a Self-Signed Root Certificate"
echo "4. Create a Certificate Signing Request (CSR)"
echo "5. Create Extension File for Certificate"
echo "6. Sign the Certificate with a CA"
echo "7. Build the Trust Chain File"
echo "8. Build the Distribution Chain File"
echo "9. Certificate Verification"
echo "10. Inspect Certificate Details"
echo "11. Revoke a Certificate"
echo "12. View Revoked Certificates"
echo "13. Generate CRL (Certificate Revocation List)"
echo "14. Build Combined CRL Chain (CA to Root CA)"
echo "15. View CRL Details"
echo "16. Verify Certificate Against CRL"
echo "17. Configure CRL Auto-Update Schedule"
echo "18. Publish CRL (prepare for distribution)"
echo "19. Generate Certificate Report (CSV)"
echo "20. Verify CRL Database Integrity"
echo "21. Encrypt a Message (AES+RSA)"
echo "22. Sign an Encrypted Message"
echo "23. Verify Message Signature"
echo "24. Decrypt a Message"
echo "25. View existing Repositories"
echo "26. Exit"
echo "--------------------------------------------------------------"

read -p "Select an option: " option

case $option in
    1) 
        # Show existing repositories
        list_repositories
        read -p "Continue with creating a new repository? (yes/no): " proceed
        if [[ "$proceed" == "yes" || "$proceed" == "y" ]]; then
            : # continua
        else
            echo "Cancelled."
            exit 0
        fi
        
        read -p "Enter the name of the Repository: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi

        echo "Select the repository type:"
        echo "1) Root CA"
        echo "2) Intermediate CA"
        echo "3) Entity"
        read -p "Enter the type (1-3): " repo_type

        case "$repo_type" in
            1)
                repo_kind="rootca"
                parent_folder="pki"
                target_folder="pki/$workspace_name"
                extra_dir="rootca"
                ;;
            2)
                repo_kind="interca"
                read -p "Enter the name of the parent CA repository: " parent_name
                if ! validate_name "$parent_name"; then exit 1; fi
                parent_folder=$(find_workspace "$parent_name")
                if [ -z "$parent_folder" ]; then
                    echo "Error: Parent repository '$parent_name' does not exist."
                    exit 1
                fi
                if ! is_ca_workspace "$parent_folder"; then
                    echo "Error: Parent repository '$parent_name' is not a CA."
                    exit 1
                fi
                mkdir -p "$parent_folder/sons"
                target_folder="$parent_folder/sons/$workspace_name"
                extra_dir="interca"
                ;;
            3)
                repo_kind="entity"
                read -p "Enter the name of the parent CA repository: " parent_name
                if ! validate_name "$parent_name"; then exit 1; fi
                parent_folder=$(find_workspace "$parent_name")
                if [ -z "$parent_folder" ]; then
                    echo "Error: Parent repository '$parent_name' does not exist."
                    exit 1
                fi
                if ! is_ca_workspace "$parent_folder"; then
                    echo "Error: Parent repository '$parent_name' is not a CA."
                    exit 1
                fi
                mkdir -p "$parent_folder/sons"
                target_folder="$parent_folder/sons/$workspace_name"
                extra_dir=""
                ;;
            *)
                echo "Invalid repository type."
                exit 1
                ;;
        esac

        if [ "$repo_kind" = "rootca" ] && [ ! -d "$parent_folder" ]; then
            mkdir -p "$parent_folder"
        fi

        if [ -d "$target_folder" ]; then
            echo "Error: A repository already exists at '$target_folder'."
            exit 1
        fi

        echo "--------------------------------------------------------------"
        echo "Repository will be created at:"
        echo "  $target_folder"
        echo "--------------------------------------------------------------"
        read -p "Continue? (yes/no): " confirm
        if [[ "$confirm" != "yes" && "$confirm" != "y" ]]; then
            echo "Creation cancelled."
            exit 1
        fi

        mkdir -p "$target_folder"
        mkdir -p "$target_folder/certs" "$target_folder/crl" "$target_folder/newcerts" "$target_folder/private" "$target_folder/csr" "$target_folder/sons"
        if [ -n "$extra_dir" ]; then
            mkdir -p "$target_folder/$extra_dir"
        fi

        chmod 700 "$target_folder/private"

        if [ "$repo_kind" != "entity" ]; then
            initialize_crl_files "$target_folder/certs"
        fi

        echo "Repository created successfully at $target_folder"
        ;;

    2)
        read -p "Enter the name of the Repository that needs the Key Pair: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi
        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist. Create it first (option 1)."
            exit 1
        fi
        if [ ! -d "$workspace_path/private" ]; then
            echo "Workspace '$workspace_name' path '$workspace_path' has no private folder."
            exit 1
        fi
        cd "$workspace_path/private" || exit
        if ls *.key >/dev/null 2>&1; then
            echo "A key file already exists in this folder. Exit."
            exit 1
        fi
        key_name="$workspace_name"
        openssl genrsa -out "$key_name.key" 4096
        echo "Key pair generated as $key_name.key"
        openssl rsa -in "$key_name.key" -pubout -out "${key_name}_public.key"
        echo "Public key extracted as ${key_name}_public.key"
        ;;

    3)
        read -p "Enter the name of the Repository for the Self-Signed Root Certificate: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi
        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist. Create it first (option 1)."
            exit 1
        fi
        if ls "$workspace_path/certs"/*.conf >/dev/null 2>&1; then
            echo "A configuration file already exists in this folder."
        else
            read -p "Enter the Country Code (C) for the certificate: " C
            read -p "Enter the State (ST) for the certificate: " ST
            read -p "Enter the City (L) for the certificate: " L
            read -p "Enter the Organization (O) for the certificate: " O
            read -p "Enter the Organizational Unit (OU) for the certificate: " OU
            read -p "Enter the Common Name (CN) for the certificate: " CN
            read -p "Enter the Email Address (E) for the certificate: " Mail
            cd "$workspace_path/certs" || exit
            cat > CertCA.conf <<EOF
[ req ]
default_bits        = 4096
prompt              = no
default_keyfile     = TBD
distinguished_name = req_distinguished_name
req_extensions     = v3_req
[ req_distinguished_name ]
C  = $C
ST = $ST
L  = $L
O  = $O
OU = $OU
CN = $CN
emailAddress = $Mail
[ v3_ca ]
basicConstraints = CA:TRUE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer:always
[ v3_req ]
basicConstraints = CA:FALSE
keyUsage = nonRepudiation, digitalSignature, keyEncipherment
EOF
            echo "Created config file"
            cd - >/dev/null || exit
        fi

        key_file=$(find "$workspace_path/private" -name "*.key" | head -1)
        if [ -z "$key_file" ]; then
            echo "No private key found in the private folder for $workspace_name"
            exit 1
        fi

        cert_name="$workspace_name"
        openssl req -x509 -new -nodes -key "$key_file" \
                -sha256 -days 3650 \
                -config "$workspace_path/certs/CertCA.conf" \
                -out "$workspace_path/certs/$cert_name.crt"
        echo "Self-signed certificate created as $cert_name.crt"

        update_index_on_cert_signing "$workspace_path/certs/$cert_name.crt"
        ;;

    4)
        read -p "Enter the name of the Repository for the Certificate Signing Request: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi
        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist. Create it first (option 1)."
            exit 1
        fi
        if [ "$(get_workspace_type "$workspace_path")" = "rootca" ]; then
            echo "Option 4 is not allowed for Root CA '$workspace_name'."
            echo "Create CSR only for other layers."
            exit 1
        fi
        key_file=$(find "$workspace_path/private" -name "*.key" | head -1)
        if [ -z "$key_file" ]; then
            echo "No private key found in the private folder for $workspace_name."
            exit 1
        fi
        if ls "$workspace_path/csr"/*.csr >/dev/null 2>&1; then
            echo "A CSR file already exists in this folder. Exit."
            exit 1
        fi
        read -p "Enter the Country Code (C) for the certificate: " C
        read -p "Enter the State (ST) for the certificate: " ST
        read -p "Enter the Organization (O) for the certificate: " O
        read -p "Enter the Common Name (CN) for the certificate: " CN
        csr_name="$workspace_name"
        openssl req -new -key "$key_file" \
                -out "$workspace_path/csr/$csr_name.csr" \
                -subj "/C=$C/ST=$ST/O=$O/CN=$CN"
        echo "Certificate Signing Request created as $csr_name.csr"
        ;;

    5)
        read -p "Enter the name of the Repository for the Certificate Extension File: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi
        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist. Create it first (option 1)."
            exit 1
        fi
        workspace_type=$(get_workspace_type "$workspace_path")
        if [ "$workspace_type" = "rootca" ]; then
            echo "Option 5 is not allowed for Root CA '$workspace_name'."
            exit 1
        fi
        if ls "$workspace_path/certs"/*.ext >/dev/null 2>&1; then
            echo "An extension file already exists in this folder. Exit."
            exit 1
        fi
        ext_name="$workspace_name"
        if [ "$workspace_type" = "interca" ]; then
            cat > "$workspace_path/certs/$ext_name.ext" <<EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
subjectKeyIdentifier = hash
EOF
        else
            cat > "$workspace_path/certs/$ext_name.ext" <<EOF
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EOF
#subjectAltName=@alt_names
#[alt_names]
        fi
        echo "Extension file created as $ext_name.ext in $workspace_path/certs"
        ;;

    6)
        read -p "Enter the name of the Repository whose Certificate needs to be signed by a CA: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi
        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist. Create it first (option 1)."
            exit 1
        fi
        if [ "$(get_workspace_type "$workspace_path")" = "rootca" ]; then
            echo "Root CA '$workspace_name' must create a self-signed certificate with option 3."
            exit 1
        fi

        ca_path=$(get_parent_workspace "$workspace_path")
        if [ -z "$ca_path" ]; then
            echo "Error: No parent CA found for workspace '$workspace_name'."
            exit 1
        fi

        ca_key=$(find "$ca_path/private" -name "*.key" 2>/dev/null | head -1)
        ca_cert=$(find "$ca_path/certs" -maxdepth 1 -name "*.crt" ! -name "ca_chain.crt" ! -name "full_chain.crt" | head -1)
        if [ -z "$ca_key" ] || [ -z "$ca_cert" ]; then
            echo "Error: CA '$ca_path' missing required key or certificate files."
            exit 1
        fi
        csr_file=$(find "$workspace_path/csr" -maxdepth 1 -name "*.csr" 2>/dev/null | head -1)
        if [ -z "$csr_file" ]; then
            echo "Error: Workspace '$workspace_path' has no CSR file."
            exit 1
        fi
        ext_file=$(find "$workspace_path/certs" -maxdepth 1 -name "*.ext" 2>/dev/null | head -1)
        if [ -z "$ext_file" ]; then
            echo "Error: Workspace '$workspace_path' has no extension file in certs folder."
            exit 1
        fi
        cert_name="$workspace_name"
        read -p "Enter the number of days the certificate will be valid for: " cert_days
        if ! validate_number "$cert_days"; then exit 1; fi
        openssl x509 -req -in "$csr_file" \
                -CA "$ca_cert" -CAkey "$ca_key" -CAcreateserial \
                -out "$workspace_path/certs/$cert_name.crt" \
                -days "$cert_days" -sha256 \
                -extfile "$ext_file"
        update_index_on_cert_signing "$workspace_path/certs/$cert_name.crt"
        ;;

    7)
        read -p "Enter the name of the Repository to build the trust chain for: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi

        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist. Create it first (option 1)."
            exit 1
        fi

        cert_file=$(find "$workspace_path/certs" -maxdepth 1 -name "*.crt" ! -name "ca_chain.crt" ! -name "full_chain.crt" | head -1)
        if [ -z "$cert_file" ]; then
            echo "Error: No certificate file found in $workspace_path/certs."
            exit 1
        fi

        workspace_type=$(get_workspace_type "$workspace_path")
        certs_in_chain=()

        if [ "$workspace_type" = "rootca" ] || [ "$workspace_type" = "interca" ]; then
            certs_in_chain+=("$cert_file")
            current_path="$workspace_path"
        else
            current_path="$workspace_path"
        fi

        while true; do
            parent_workspace=$(get_parent_workspace "$current_path")
            if [ -z "$parent_workspace" ]; then
                break
            fi
            parent_cert=$(find "$parent_workspace/certs" -maxdepth 1 -name "*.crt" ! -name "ca_chain.crt" ! -name "full_chain.crt" | head -1)
            if [ -z "$parent_cert" ]; then
                break
            fi
            certs_in_chain+=("$parent_cert")
            current_path="$parent_workspace"
        done

        if [ ${#certs_in_chain[@]} -eq 0 ]; then
            echo "Error: No certificates found for chain building."
            exit 1
        fi

        output_file="$workspace_path/certs/ca_chain.crt"
        if [ -f "$output_file" ]; then
            read -p "Trust chain file already exists at $output_file. Overwrite? (yes/no): " overwrite
            if [[ "$overwrite" != "yes" && "$overwrite" != "y" ]]; then
                echo "Terminate."
                exit 1
            fi
        fi

        {
            for cert in "${certs_in_chain[@]}"; do
                cat "$cert"
            done
        } > "$output_file"

        echo "Trust chain file created at $output_file"
        echo "Included certificates:"
        for idx in "${!certs_in_chain[@]}"; do
            echo "  $((idx + 1))) ${certs_in_chain[$idx]}"
        done
        ;;

    8)
        read -p "Enter the name of the Entity to build the distribution chain for: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi

        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist. Create it first (option 1)."
            exit 1
        fi

        # Find the entity certificate
        cert_file=$(find "$workspace_path/certs" -maxdepth 1 -name "*.crt" ! -name "ca_chain.crt" ! -name "full_chain.crt" | head -1)
        if [ -z "$cert_file" ]; then
            echo "Error: No certificate file found in $workspace_path/certs."
            exit 1
        fi

        # Array to store all certificates in the chain
        certs_in_chain=("$cert_file")
        # Start walking up from the workspace
        current_path="$workspace_path"
        
        # Keep going up until we reach the pki root or find no more parents
        while [ "$current_path" != "pki" ] && [ -n "$current_path" ]; do
            # Go up one level
            parent_path=$(dirname "$(dirname "$current_path")")
            
            # Check if parent_path contains a certs folder
            if [ -d "$parent_path/certs" ]; then
                parent_cert=$(find "$parent_path/certs" -maxdepth 1 -name "*.crt" ! -name "ca_chain.crt" ! -name "full_chain.crt" | head -1)
                if [ -n "$parent_cert" ]; then
                    certs_in_chain+=("$parent_cert")
                    current_path="$parent_path"
                else
                    break
                fi
            else
                break
            fi
        done

        output_file="$workspace_path/certs/full_chain.crt"
        if [ -f "$output_file" ]; then
            read -p "Distribution chain file already exists at $output_file. Overwrite? (yes/no): " overwrite
            if [[ "$overwrite" != "yes" && "$overwrite" != "y" ]]; then
                echo "Terminate."
                exit 1
            fi
        fi

        # Concatenate all certificates
        {
            for cert in "${certs_in_chain[@]}"; do
                cat "$cert"
            done
        } > "$output_file"
        
        echo "Distribution chain file created at $output_file"
        echo "Included certificates:"
        for idx in "${!certs_in_chain[@]}"; do
            echo "  $((idx + 1))) ${certs_in_chain[$idx]}"
        done
        ;;

    9)
        read -p "Enter the name of the Entity to verify: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi

        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist."
            exit 1
        fi

        # Get certificate to be verified
        entity_cert=$(find "$workspace_path/certs" -maxdepth 1 -name "*.crt" ! -name "ca_chain.crt" ! -name "full_chain.crt" | head -1)
        if [ -z "$entity_cert" ]; then
            echo "Error: Entity certificate not found in $workspace_path/certs."
            exit 1
        fi

        # Get the trust chain to verify against
        trust_chain="$workspace_path/certs/ca_chain.crt"
        if [ ! -f "$trust_chain" ]; then
            echo "Error: ca_chain.crt not found."
            echo "A trust chain is required to verify the certificate."
            exit 1
        fi

        # Count certificates in the selected file
        chain_cert_count=$(grep -c "BEGIN CERTIFICATE" "$trust_chain")
        echo "--------------------------------------------------------------"
        echo "Verifying entitiy certificate: $entity_cert"
        echo "Trust chain:                   $trust_chain"
        echo "Certificates in chain:         $chain_cert_count"
        echo "--------------------------------------------------------------"

        if openssl verify -CAfile "$trust_chain" "$entity_cert"; then
            echo "Result: VALID"
        else
            echo "Result: INVALID"
        fi

        echo "--------------------------------------------------------------"
        ;;

    10)
        read -p "Enter the name of the Entity to inspect certificate details: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi

        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist. Create it first (option 1)."
            exit 1
        fi

        cert_file=$(find "$workspace_path/certs" -maxdepth 1 -name "*.crt" | head -1)
        if [ -z "$cert_file" ]; then
            echo "Error: No certificate file found in $workspace_path/certs."
            exit 1
        fi

        echo "--------------------------------------------------------------"
        echo "Certificate Details for: $cert_file"
        echo "--------------------------------------------------------------"
        openssl x509 -in "$cert_file" -text -noout
        ;; 

    11)
        # Revoke a Certificate
        read -p "Enter the name of the Entity/Person who owns the certificate to revoke: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi
        
        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist."
            exit 1
        fi
        
        # Find certificate in certs folder
        cert_files=($(find "$workspace_path/certs" -maxdepth 1 -name "*.crt" ! -name "ca_chain.crt" ! -name "full_chain.crt" | sort))
        if [ ${#cert_files[@]} -eq 0 ]; then
            echo "Error: No certificate files found."
            exit 1
        fi
        
        if [ ${#cert_files[@]} -eq 1 ]; then
            cert_name=$(basename "${cert_files[0]}" .crt)
        else
            echo "Multiple certificates found:"
            for i in "${!cert_files[@]}"; do
                echo "  $((i+1))) $(basename "${cert_files[$i]}")"
            done
            read -p "Select certificate (1-${#cert_files[@]}): " cert_choice
            if ! [[ "$cert_choice" =~ ^[0-9]+$ ]] || [ "$cert_choice" -lt 1 ] || [ "$cert_choice" -gt ${#cert_files[@]} ]; then
                echo "Invalid choice."
                exit 1
            fi
            cert_name=$(basename "${cert_files[$((cert_choice-1))]}" .crt)
        fi
        
        echo "--------------------------------------------------------------"
        echo "Revocation Reason Codes:"
        echo "--------------------------------------------------------------"
        echo "1. unspecified (default)"
        echo "2. keyCompromise"
        echo "3. CACompromise"
        echo "4. affiliationChanged"
        echo "5. superseded"
        echo "6. cessationOfOperation"
        echo "7. certificateHold"
        echo "8. removeFromCRL"
        echo "9. aACompromise"
        echo "--------------------------------------------------------------"
        read -p "Select reason (1-9): " reason_choice
        
        case "$reason_choice" in
            1) reason="unspecified" ;;
            2) reason="keyCompromise" ;;
            3) reason="CACompromise" ;;
            4) reason="affiliationChanged" ;;
            5) reason="superseded" ;;
            6) reason="cessationOfOperation" ;;
            7) reason="certificateHold" ;;
            8) reason="removeFromCRL" ;;
            9) reason="aACompromise" ;;
            *) reason="unspecified" ;;
        esac
        
        revoke_certificate "$cert_name" "$workspace_path" "$reason"
        ;;

    12)
        # View Revoked Certificates
        read -p "Enter the name of the CA/Intermediate to view revoked certificates: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi
        
        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist."
            exit 1
        fi
        
        get_revoked_certificates "$workspace_path/certs"
        ;;

    13)
        # Generate CRL
        read -p "Enter the name of the CA/Intermediate repository to generate CRL: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi
        
        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist."
            exit 1
        fi
        if ! is_ca_workspace "$workspace_path"; then
            echo "Error: CRL generation is only allowed for Root CA or Intermediate CA repositories."
            exit 1
        fi
        
        certs_folder="$workspace_path/certs"
        crl_folder="$workspace_path/crl"
        index_file="$certs_folder/index.txt"
        ca_cert=$(find "$certs_folder" -maxdepth 1 -name "*.crt" ! -name "ca_chain.crt" ! -name "full_chain.crt" | head -1)
        ca_key=$(find "$workspace_path/private" -maxdepth 1 -name "*.key" | head -1)
        
        if [ -z "$ca_cert" ] || [ -z "$ca_key" ]; then
            echo "Error: CA certificate or key not found."
            exit 1
        fi
        
        if [ ! -f "$index_file" ]; then
            echo "Error: index.txt not found. Initialize CRL first."
            exit 1
        fi
        
        # Get current CRL number
        crlnumber=$(cat "$certs_folder/crlnumber")
        crl_file="$crl_folder/${crlnumber}_CRL.pem"
        
        # Create archive folder if needed
        mkdir -p "$crl_folder/archive"
        mkdir -p "$crl_folder/distribution"
        
        # Generate CRL
        openssl ca -config /dev/stdin -gencrl -keyfile "$ca_key" -cert "$ca_cert" \
            -out "$crl_file" -crldays 30 <<EOF
[ ca ]
default_ca = CA_default

[ CA_default ]
dir              = $certs_folder
database         = $index_file
new_certs_dir    = $certs_folder/newcerts
certificate      = $ca_cert
private_key      = $ca_key
crlnumber        = $certs_folder/crlnumber
crl              = $crl_file
default_md       = sha256


[ policy_anything ]
countryName             = optional
stateOrProvinceName     = optional
localityName            = optional
organizationName        = optional
organizationalUnitName  = optional
commonName              = supplied
emailAddress            = optional
EOF
        
        if [ $? -eq 0 ]; then
            # Increment CRL number
            echo $((crlnumber + 1)) > "$certs_folder/crlnumber"
            
            # Archive CRL with date stamp
            cp "$crl_file" "$crl_folder/archive/crl_$(date +%Y-%m-%d_%H%M%S).pem"
            
            echo "CRL generated: $crl_file"
            echo "CRL version: $crlnumber"
            echo "Valid for 30 days"
        else
            echo "Error generating CRL. Check configuration and try again."
            exit 1
        fi
        ;;

    14)
        # Build Combined CRL Chain from selected CA to Root CA
        read -p "Enter the name of the CA/Intermediate repository to build the combined CRL chain: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi

        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist."
            exit 1
        fi

        if ! is_ca_workspace "$workspace_path"; then
            echo "Error: Combined CRL chain is only available for Root CA or Intermediate CA repositories."
            exit 1
        fi

        output_dir="$workspace_path/crl"
        combined_crl_path="$output_dir/combined_crl.pem"
        crl_files=()
        current_path="$workspace_path"

        while true; do
            latest_crl=$(find "$current_path/crl" -maxdepth 1 -name "*_CRL.pem" -type f 2>/dev/null | sort -V | tail -1)
            if [ -z "$latest_crl" ]; then
                echo "Error: No CRL files found in $current_path/crl"
                exit 1
            fi
            crl_files+=("$latest_crl")

            parent_workspace=$(get_parent_workspace "$current_path")
            if [ -z "$parent_workspace" ]; then
                break
            fi
            current_path="$parent_workspace"
        done

        if [ ${#crl_files[@]} -eq 0 ]; then
            echo "Error: No CRL files found for the CA chain."
            exit 1
        fi

        if [ -f "$combined_crl_path" ]; then
            read -p "combined_crl.pem already exists. Overwrite? (yes/no): " overwrite
            if [[ "$overwrite" != "yes" && "$overwrite" != "y" ]]; then
                echo "Terminate."
                exit 1
            fi
        fi

        {
            for crl in "${crl_files[@]}"; do
                cat "$crl"
            done
        } > "$combined_crl_path"

        echo "Combined CRL chain created at $combined_crl_path"
        echo "Included CRLs:"
        for idx in "${!crl_files[@]}"; do
            echo "  $((idx + 1))) ${crl_files[$idx]}"
        done
        ;;

    15)
        # View CRL Details
        read -p "Enter the name of the CA/Intermediate: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi
        
        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist."
            exit 1
        fi
        
        crl_folder="$workspace_path/crl"
        
        if [ ! -d "$crl_folder" ]; then
            echo "No CRL folder found."
            exit 1
        fi
        
        # Find latest CRL
        latest_crl=$(find "$crl_folder" -maxdepth 1 -name "*_CRL.pem" -type f | sort -V | tail -1)
        
        if [ -z "$latest_crl" ]; then
            echo "No CRL files found."
            exit 1
        fi
        
        echo "--------------------------------------------------------------"
        echo "CRL Details for: $latest_crl"
        echo "--------------------------------------------------------------"
        openssl crl -in "$latest_crl" -text -noout
        echo "--------------------------------------------------------------"
        
        # Count revoked certificates
        revoked_count=$(openssl crl -in "$latest_crl" -text -noout | grep -c "Serial Number:")
        echo "Number of revoked certificates: $revoked_count"
        ;;

    16)
        # Verify Certificate Against CRL
        read -p "Enter the name of the Entity to verify against CRL: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi
        
        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist."
            exit 1
        fi
        
        cert_file=$(find "$workspace_path/certs" -maxdepth 1 -name "*.crt" ! -name "ca_chain.crt" ! -name "full_chain.crt" | head -1)
        if [ -z "$cert_file" ]; then
            echo "Error: No certificate found."
            exit 1
        fi
        
        # Get the trust chain to verify against
        trust_chain="$workspace_path/certs/ca_chain.crt"
        if [ ! -f "$trust_chain" ]; then
            echo "Error: ca_chain.crt not found. A trust chain is required to verify the certificate."
            exit 1
        fi

        # Get the combined CRL chain from the parent CA
        issuer_workspace=$(dirname "$(dirname "$workspace_path")")
        crl_chain="$issuer_workspace/crl/combined_crl.pem"
        if [ ! -f "$crl_chain" ]; then
            echo "Error: combined_crl.pem not found. A combined CRL chain is required to verify the certificate."
            exit 1
        fi
         
        chain_count=$(grep -c "BEGIN CERTIFICATE" "$trust_chain")
        echo "--------------------------------------------------------------"
        echo "Verifying entity certificate against CRL"
        echo "  Entity certificate   : $(basename "$cert_file")"
        echo "  Trust chain          : ca_chain.crt"
        echo "  Certificates in chain: $chain_count"
        echo "  CRL used             : $(basename "$crl_chain")"
        echo "--------------------------------------------------------------"
        
        if openssl verify -CAfile "$trust_chain" -CRLfile "$crl_chain" -crl_check_all "$cert_file"; then
            echo "Status: VALID"
        else
            echo "Status: REVOKED or INVALID"
        fi
        echo "--------------------------------------------------------------"
        ;;

    17)
        # Configure CRL Auto-Update Schedule (Cron Job)
        read -p "Enter the name of the CA/Intermediate: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi
        
        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist."
            exit 1
        fi
        
        # Get absolute path
        abs_workspace_path=$(cd "$workspace_path" && pwd)
        
        echo "--------------------------------------------------------------"
        echo "CRL Auto-Update Configuration"
        echo "--------------------------------------------------------------"
        echo "Scheduling: Daily at 02:00 AM"
        echo ""
        
        # Create the CRL update script
        crl_script="$abs_workspace_path/crl/update_crl.sh"
        mkdir -p "$abs_workspace_path/crl"
        
        cat > "$crl_script" <<'SCRIPT'
#!/bin/bash
# CRL Auto-Update Script
WORKSPACE_PATH="$1"
CERTS_FOLDER="$WORKSPACE_PATH/certs"
CRL_FOLDER="$WORKSPACE_PATH/crl"
INDEX_FILE="$CERTS_FOLDER/index.txt"
CA_CERT=$(find "$CERTS_FOLDER" -maxdepth 1 -name "*.crt" ! -name "ca_chain.crt" ! -name "full_chain.crt" | head -1)
CA_KEY=$(find "$WORKSPACE_PATH/private" -maxdepth 1 -name "*.key" | head -1)

if [ -z "$CA_CERT" ] || [ -z "$CA_KEY" ] || [ ! -f "$INDEX_FILE" ]; then
    echo "Error: Missing required files for CRL generation"
    exit 1
fi

# Get current CRL number
CRLNUMBER=$(cat "$CERTS_FOLDER/crlnumber")
CRL_FILE="$CRL_FOLDER/${CRLNUMBER}_CRL.pem"

# Create archive folder
mkdir -p "$CRL_FOLDER/archive"
mkdir -p "$CRL_FOLDER/distribution"

# Generate CRL
openssl ca -config /dev/stdin -gencrl -keyfile "$CA_KEY" -cert "$CA_CERT" \
    -out "$CRL_FILE" -crldays 30 <<EOF
[ ca ]
default_ca = CA_default

[ CA_default ]
dir              = $CERTS_FOLDER
database         = $INDEX_FILE
new_certs_dir    = $CERTS_FOLDER/newcerts

[ policy_anything ]
countryName             = optional
stateOrProvinceName     = optional
localityName            = optional
organizationName        = optional
organizationalUnitName  = optional
commonName              = supplied
emailAddress            = optional
EOF

if [ $? -eq 0 ]; then
    # Increment CRL number
    echo $((CRLNUMBER + 1)) > "$CERTS_FOLDER/crlnumber"
    
    # Archive CRL with date stamp
    cp "$CRL_FILE" "$CRL_FOLDER/archive/crl_$(date +%Y-%m-%d_%H%M%S).pem"
    
    # Copy to distribution folder
    cp "$CRL_FILE" "$CRL_FOLDER/distribution/latest_CRL.pem"
    
    # Rotate old CRL archives (keep last 30 days)
    find "$CRL_FOLDER/archive" -name "crl_*.pem" -mtime +30 -delete
    
    echo "$(date '+%Y-%m-%d %H:%M:%S') - CRL generated successfully" >> "$CRL_FOLDER/crl_update.log"
else
    echo "$(date '+%Y-%m-%d %H:%M:%S') - CRL generation failed" >> "$CRL_FOLDER/crl_update.log"
    exit 1
fi
SCRIPT
        
        chmod +x "$crl_script"
        
        echo "CRL update script created: $crl_script"
        echo ""
        echo "To activate cron job, add this line to your crontab (crontab -e):"
        echo "0 2 * * * $crl_script $abs_workspace_path >> $abs_workspace_path/crl/cron.log 2>&1"
        echo ""
        echo "Or run this command to add it automatically:"
        echo "(crontab -l 2>/dev/null; echo '0 2 * * * $crl_script $abs_workspace_path >> $abs_workspace_path/crl/cron.log 2>&1') | crontab -"
        ;;

    18)
        # Publish CRL
        read -p "Enter the name of the CA/Intermediate: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi
        
        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist."
            exit 1
        fi
        
        crl_folder="$workspace_path/crl"
        dist_folder="$crl_folder/distribution"
        
        if [ ! -d "$crl_folder" ]; then
            echo "No CRL folder found."
            exit 1
        fi
        
        mkdir -p "$dist_folder"
        
        # Find latest CRL
        latest_crl=$(find "$crl_folder" -maxdepth 1 -name "*_CRL.pem" -type f | sort -V | tail -1)
        
        if [ -z "$latest_crl" ]; then
            echo "No CRL files found."
            exit 1
        fi
        
        # Copy to distribution folder
        cp "$latest_crl" "$dist_folder/latest_CRL.pem"
        
        # Create metadata file
        cat > "$dist_folder/crl_metadata.txt" <<EOF
CRL Distribution Point Metadata
================================
Generated: $(date '+%Y-%m-%d %H:%M:%S')
CRL File: $latest_crl
Valid for: 30 days
Next Update: $(date -d '+30 days' '+%Y-%m-%d %H:%M:%S')

Note: This CRL is prepared for distribution.
Configure your HTTP/LDAP server to serve this file.
EOF
        
        echo "CRL published to: $dist_folder"
        echo "CRL Metadata: $dist_folder/crl_metadata.txt"
        echo ""
        echo "------------ CRL Metadata ---------"
        cat "$dist_folder/crl_metadata.txt"
        ;;

    19)
        # Generate Certificate Report (CSV)
        read -p "Enter the name of the CA/Intermediate to generate report: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi
        
        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist."
            exit 1
        fi
        
        certs_folder="$workspace_path/certs"
        index_file="$certs_folder/index.txt"
        report_file="$certs_folder/certificate_report_$(date +%Y%m%d_%H%M%S).csv"
        
        if [ ! -f "$index_file" ]; then
            echo "Error: index.txt not found."
            exit 1
        fi
        
        # Create CSV header
        cat > "$report_file" <<EOF
Serial,Status,Expiry Date,Revoke Date,Revoke Reason,Subject
EOF
        
        # Parse index.txt and add to CSV
        while IFS=$'\t' read -r status expiry revoke_info serial unknown subject; do
            revoke_date=""
            revoke_reason=""
            
            if [ "$status" = "R" ]; then
                revoke_date=$(echo "$revoke_info" | cut -d',' -f1)
                revoke_reason=$(echo "$revoke_info" | cut -d',' -f2)
            fi
            
            echo "$serial,$status,$expiry,$revoke_date,$revoke_reason,$subject" >> "$report_file"
        done < "$index_file"
        
        echo "Report generated: $report_file"
        echo ""
        echo "Report Summary:"
        echo "--------------------------------------------------------------"
        
        # Count certificates
        total=$(wc -l < "$index_file")
        valid=$(grep -c "^V" "$index_file" || true)
        revoked=$(grep -c "^R" "$index_file" || true)
        
        echo "Total Certificates: $total"
        echo "Valid Certificates: $valid"
        echo "Revoked Certificates: $revoked"
        echo ""
        echo "CSV Report: $report_file"
        ;;

    20)
        # Verify CRL Database Integrity
        read -p "Enter the name of the CA/Intermediate: " workspace_name
        if ! validate_name "$workspace_name"; then exit 1; fi
        
        workspace_path=$(find_workspace "$workspace_name")
        if [ -z "$workspace_path" ]; then
            echo "Workspace '$workspace_name' does not exist."
            exit 1
        fi
        
        certs_folder="$workspace_path/certs"
        index_file="$certs_folder/index.txt"
        serial_file="$certs_folder/serial"
        crlnumber_file="$certs_folder/crlnumber"
        
        echo "--------------------------------------------------------------"
        echo "CRL Database Integrity Check"
        echo "--------------------------------------------------------------"
        echo ""
        
        # Check index.txt
        if [ -f "$index_file" ]; then
            echo "index.txt exists"
            echo "Lines: $(wc -l < "$index_file")"
        else
            echo "index.txt NOT found"
        fi
        
        # Check serial
        if [ -f "$serial_file" ]; then
            current_serial=$(cat "$serial_file")
            echo "serial exists (current: $current_serial)"
        else
            echo "serial NOT found"
        fi
        
        # Check crlnumber
        if [ -f "$crlnumber_file" ]; then
            current_crlnumber=$(cat "$crlnumber_file")
            echo "crlnumber exists (current: $current_crlnumber)"
        else
            echo "crlnumber NOT found"
        fi
        
        echo ""
        echo "Certificate Files:"
        cert_count=$(find "$certs_folder" -maxdepth 1 -name "*.crt" ! -name "ca_chain.crt" ! -name "full_chain.crt" | wc -l)
        echo "  Count: $cert_count"
        
        echo ""
        echo "CRL Files:"
        crl_count=$(find "$workspace_path/crl" -maxdepth 1 -name "*_CRL.pem" 2>/dev/null | wc -l)
        echo "  Count: $crl_count"
        
        echo ""
        echo "Archive Files:"
        archive_count=$(find "$workspace_path/crl/archive" -maxdepth 1 -name "crl_*.pem" 2>/dev/null | wc -l)
        echo "  Count: $archive_count (keeping for 30 days)"
        
        echo ""
        echo "--------------------------------------------------------------"
        echo "Integrity check complete"
        ;;

    21)
        # Encrypt a Message (AES+RSA)
        read -p "Enter the name of the Entity/CA who sends the message: " sender_name
        if ! validate_name "$sender_name"; then exit 1; fi
        sender_path=$(find_workspace "$sender_name")
        if [ -z "$sender_path" ]; then
            echo "Workspace '$sender_name' does not exist."
            exit 1
        fi
        
        read -p "Enter the name of the Entity/CA who receives the message: " recipient_name
        if ! validate_name "$recipient_name"; then exit 1; fi
        recipient_path=$(find_workspace "$recipient_name")
        if [ -z "$recipient_path" ]; then
            echo "Workspace '$recipient_name' does not exist."
            exit 1
        fi
        
        read -p "Enter the path to the message file to encrypt: " message_file
        if [ ! -f "$message_file" ]; then
            echo "Error: Message file '$message_file' not found."
            exit 1
        fi
        
        recipient_cert=$(find "$recipient_path/certs" -maxdepth 1 -name "*.crt" ! -name "ca_chain.crt" ! -name "full_chain.crt" | head -1)
        if [ -z "$recipient_cert" ]; then
            echo "Error: No certificate found for recipient."
            exit 1
        fi

        mkdir -p "$sender_path/messages"
        message_name=$(basename "$message_file")
        
        recipient_pub="$sender_path/messages/recipient_pub.pem"
        openssl x509 -in "$recipient_cert" -noout -pubkey > "$recipient_pub"
        
        # Generate AES key (256-bit)
        aes_key_file="$sender_path/messages/${message_name}.aes_key"
        #openssl rand -hex 32 > "$aes_key_file"
        openssl rand -out "$aes_key_file" 32 
        
        # Encrypt message with AES-256-CBC
        encrypted_msg="$sender_path/messages/${message_name}.encrypted"
        openssl enc -aes-256-cbc -salt -pbkdf2 -in "$message_file" -out "$encrypted_msg" -pass file:"$aes_key_file"
        
        # Encrypt AES key with recipient's public key
        encrypted_key="$sender_path/messages/${message_name}.aes_key.encrypted"
        openssl pkeyutl -encrypt -pubin -inkey "$recipient_pub" -in "$aes_key_file" -out "$encrypted_key"
        
        echo "--------------------------------------------------------------"
        echo "Message encrypted successfully"
        echo "--------------------------------------------------------------"
        echo "Original message: $message_file"
        echo "Encrypted message: $encrypted_msg"
        echo "Encrypted AES key: $encrypted_key"
        echo "Sender: $sender_name"
        echo "Recipient: $recipient_name"
        echo "--------------------------------------------------------------"
        ;;

    22)
        # Sign an Encrypted Message
        read -p "Enter the name of the Entity/CA who signs the message: " sender_name
        if ! validate_name "$sender_name"; then exit 1; fi
        sender_path=$(find_workspace "$sender_name")
        if [ -z "$sender_path" ]; then
            echo "Workspace '$sender_name' does not exist."
            exit 1
        fi
        
        read -p "Enter the path to the encrypted message file: " encrypted_msg_file
        if [ ! -f "$encrypted_msg_file" ]; then
            echo "Error: Encrypted message file '$encrypted_msg_file' not found."
            exit 1
        fi
        
        sender_key=$(find "$sender_path/private" -maxdepth 1 -name "*.key" | head -1)
        if [ -z "$sender_key" ]; then
            echo "Error: No private key found for sender."
            exit 1
        fi
        
        sender_cert=$(find "$sender_path/certs" -maxdepth 1 -name "*.crt" ! -name "ca_chain.crt" ! -name "full_chain.crt" | head -1)
        if [ ! -s "$encrypted_msg_file" ]; then
            echo "Error: File is empty."
            exit 1
        fi
        
        # Sign the encrypted message
        signature_file="${encrypted_msg_file}.signature"
        openssl dgst -sha256 -sign "$sender_key" -out "$signature_file" "$encrypted_msg_file"

        cp "$sender_cert" "${encrypted_msg_file}.cert"
        
        echo "--------------------------------------------------------------"
        echo "Message signed successfully"
        echo "--------------------------------------------------------------"
        echo "Encrypted message: $encrypted_msg_file"
        echo "Signature: $signature_file"
        echo "Signer: $sender_name"
        echo "--------------------------------------------------------------"
        ;;

        #TODO: understand if could be a good idea to create a single file with the encrypted message, signature and certificate (e.g. using PKCS#7 or CMS format) instead of separate files for easier distribution and verification.
        #tar -czf "${encrypted_msg_file}.package.tar.gz" \
        #         "$encrypted_msg_file" \
        #         "$signature_file" \
        #         "${encrypted_msg_file}.cert

    23)
        # Verify Message Signature
        read -p "Enter the name of the Entity/CA who signed the message: " sender_name
        if ! validate_name "$sender_name"; then exit 1; fi
        sender_path=$(find_workspace "$sender_name")
        if [ -z "$sender_path" ]; then
            echo "Workspace '$sender_name' does not exist."
            exit 1
        fi
        
        read -p "Enter the path to the encrypted message file: " encrypted_msg_file
        if [ ! -f "$encrypted_msg_file" ]; then
            echo "Error: Message file '$encrypted_msg_file' not found."
            exit 1
        fi
        
        read -p "Enter the path to the signature file: " signature_file
        if [ ! -f "$signature_file" ]; then
            echo "Error: Signature file '$signature_file' not found."
            exit 1
        fi
        
        sender_cert=$(find "$sender_path/certs" -maxdepth 1 -name "*.crt" ! -name "ca_chain.crt" ! -name "full_chain.crt" | head -1)
        if [ -z "$sender_cert" ]; then
            echo "Error: No certificate found for sender."
            exit 1
        fi

        sender_pub="$sender_path/messages/sender_pub.pem"
        openssl x509 -in "$sender_cert" -noout -pubkey > "$sender_pub"
        
        # STEP 1: Verify signature
        echo "--------------------------------------------------------------"
        echo "Verifying message signature..."
        echo "--------------------------------------------------------------"
        
        if openssl dgst -sha256 -verify "$sender_pub" -signature "$signature_file" "$encrypted_msg_file" >/dev/null 2>&1; then
            echo "Signature verification: VALID"
        else
            echo "Signature verification: INVALID or CORRUPTED"
            exit 1
        fi

        # STEP 2: PKI Verification
        issuer_path=$(dirname "$(dirname "$sender_path")")
        trust_chain="$issuer_path/certs/ca_chain.crt"
        if [ ! -f "$trust_chain" ]; then
            echo "Error: Trust chain not found."
            exit 1
        fi

        crl_chain="$issuer_path/crl/combined_crl.pem"
        if [ ! -f "$crl_chain" ]; then
            echo "Error: Combined CRL not found."
            exit 1
        fi
        
        if openssl verify -CAfile "$trust_chain" -CRLfile "$crl_chain" -crl_check_all "$sender_cert" >/dev/null 2>&1; then
            echo "Certificate status: VALID"
        else
            echo "Certificate status: REVOKED or INVALID"
            exit 1
        fi

        echo "--------------------------------------------------------------"
        echo "Signer: $sender_name"
        echo "--------------------------------------------------------------"
        ;;

    24)
        # Decrypt a Message
        read -p "Enter the name of the Entity/CA who receives the message: " recipient_name
        if ! validate_name "$recipient_name"; then exit 1; fi
        recipient_path=$(find_workspace "$recipient_name")
        if [ -z "$recipient_path" ]; then
            echo "Workspace '$recipient_name' does not exist."
            exit 1
        fi
        
        read -p "Enter the path to the encrypted message file: " encrypted_msg_file
        if [ ! -f "$encrypted_msg_file" ]; then
            echo "Error: Encrypted message file '$encrypted_msg_file' not found."
            exit 1
        fi
        
        read -p "Enter the path to the encrypted AES key file: " encrypted_key_file
        if [ ! -f "$encrypted_key_file" ]; then
            echo "Error: Encrypted key file '$encrypted_key_file' not found."
            exit 1
        fi
        
        recipient_key=$(find "$recipient_path/private" -maxdepth 1 -name "*.key" | head -1)
        if [ -z "$recipient_key" ]; then
            echo "Error: No private key found for recipient."
            exit 1
        fi
        
        mkdir -p "$recipient_path/messages"
        
        # Decrypt AES key with recipient's private key
        aes_key_file="$recipient_path/messages/temp_aes_key.txt"
        openssl pkeyutl -decrypt -inkey "$recipient_key" -in "$encrypted_key_file" -out "$aes_key_file"
        
        # Decrypt message with AES key
        message_name=$(basename "$encrypted_msg_file" .encrypted)
        decrypted_msg="$recipient_path/messages/${message_name}.decrypted"
        openssl enc -d -aes-256-cbc -pbkdf2 -in "$encrypted_msg_file" -out "$decrypted_msg" -pass file:"$aes_key_file"
        
        # Clean up temporary AES key
        rm -f "$aes_key_file"
        
        echo "--------------------------------------------------------------"
        echo "Message decrypted successfully"
        echo "--------------------------------------------------------------"
        echo "Encrypted message: $encrypted_msg_file"
        echo "Decrypted message: $decrypted_msg"
        echo "Recipient: $recipient_name"
        echo "--------------------------------------------------------------"
        ;;

    25)
        list_repositories
        ;;

    26)
        exit 0
        ;;

    *)
        echo "Option not valid."
        ;;

esac
