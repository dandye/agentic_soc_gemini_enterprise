set dotenv-load := true

# Default environment file
env_file := ".env"

# Agent module selection (default: agent_soc_manager for Pro model)
agent_module := "agent_soc_manager"

# Verbosity control
v := "0"
verbose := if v == "1" { "--verbose" } else { "" }

# Python executable (use venv if available)
export PYTHONPATH := "."
python := if path_exists(".venv") == "true" { ".venv/bin/python" } else if path_exists("venv") == "true" { "venv/bin/python" } else { "python3" }

# Management scripts
manage_gem_ent := "installation_scripts/manage_gem_ent.py"
manage_agent_engine := "installation_scripts/manage_agent_engine.py"
manage_oauth := "installation_scripts/manage_oauth.py"
manage_datastore := "installation_scripts/manage_datastore.py"
manage_rag := "installation_scripts/manage_rag.py"
manage_gcs := "installation_scripts/manage_gcs.py"
manage_vertex_ai := "installation_scripts/manage_vertex_ai.py"
manage_models := "installation_scripts/manage_models.py"
manage_secret := "installation_scripts/manage_secret.py"
manage_harvest := "installation_scripts/harvest_investigations.py"
manage_elastic := "installation_scripts/manage_elasticsearch.py"
manage_eval := "installation_scripts/manage_eval.py"
manage_neo4j := "installation_scripts/manage_neo4j.py"
manage_alloydb := "installation_scripts/manage_alloydb.py"
manage_licenses := "installation_scripts/manage_licenses.py"
manage_aqua := "installation_scripts/manage_aqua.py"

# Global options for GCS / RAG / Data Store (override on command line)
bucket := ""
path := ""
recursive := "0"
preserve_structure := "0"
overwrite := "0"
prefix := ""
uri := ""
force := "false"
dry_run := "false"
location := ""
storage_class := ""
client_secret := ""
creds := ""
index := ""
resource := ""
runs := ""
migrate := "false"
env := ""

# Default goal
default:
    @{{ python }} installation_scripts/print_help.py {{ justfile() }}


# Validate Stage 1 prerequisites
check-prereqs:
    #!/usr/bin/env bash
    set -a; [ -f "{{env_file}}" ] && source "{{env_file}}"; set +a
    if [ -z "$GCP_PROJECT_ID" ]; then echo "ERROR: GCP_PROJECT_ID not set in {{env_file}}"; exit 1; fi
    if [ -z "$GCP_LOCATION" ]; then echo "ERROR: GCP_LOCATION not set in {{env_file}}"; exit 1; fi
    if [ -z "$GCP_STAGING_BUCKET" ]; then echo "ERROR: GCP_STAGING_BUCKET not set in {{env_file}}"; exit 1; fi
    echo "Stage 1 prerequisites validated"

# Validate Stage 2 deployment outputs
check-deploy:
    #!/usr/bin/env bash
    set -a; [ -f "{{env_file}}" ] && source "{{env_file}}"; set +a
    if [ -z "$AGENT_ENGINE_RESOURCE_NAME" ]; then echo "ERROR: AGENT_ENGINE_RESOURCE_NAME not set - run 'just agent-engine-deploy' first"; exit 1; fi
    echo "Stage 2 deployment outputs validated"

# Validate Stage 3 integration requirements
check-integration: check-deploy
    #!/usr/bin/env bash
    set -a; [ -f "{{env_file}}" ] && source "{{env_file}}"; set +a
    if [ -z "$GEM_ENT_APP_ID" ]; then echo "WARNING: GEM_ENT_APP_ID not set - required for Gemini Enterprise Agent Platform operations"; fi
    echo "Stage 3 integration requirements checked"

# Install Python dependencies
install:
    {{ python }} -m pip install -r requirements.txt

# Set up environment and install dependencies
setup:
    #!/usr/bin/env bash
    if [ ! -f "{{ env_file }}" ]; then
        echo "Creating {{ env_file }} file from template..."
        cp .env.example "{{ env_file }}"
        echo "Please edit {{ env_file }} with your configuration"
    fi
    just -f {{ justfile() }} install

# Clean up temporary files and cache
clean:
    find . -type f -name "*.pyc" -delete
    find . -type d -name "__pycache__" -delete
    find . -type d -name "*.egg-info" -exec rm -rf {} + 2>/dev/null || true

# Deploy agent engine (use agent_module=soc_agent_flash for Flash)
agent-engine-deploy description="": check-prereqs
    {{ python }} {{ manage_aqua }} snapshot --agent-module {{ agent_module }}
    {{ python }} {{ manage_agent_engine }} deploy --agent-module {{ agent_module }} {{ if description != "" { "--description " + quote(description) } else { "" } }}
    @echo "========================================"
    @echo "Agent deployment complete - check output above for resource details"
    @echo "========================================"

# Update existing agent engine in-place (preserves memory bank)
agent-engine-update description="": check-deploy
    {{ python }} {{ manage_aqua }} snapshot --agent-module {{ agent_module }}
    {{ python }} {{ manage_agent_engine }} update --agent-module {{ agent_module }} {{ if description != "" { "--description " + quote(description) } else { "" } }}
    @echo "========================================"
    @echo "Agent update complete - check output above for resource details"
    @echo "========================================"

# Deploy Pro agent (gemini-3.1-pro-preview)
agent-engine-deploy-pro: check-prereqs
    just -f {{ justfile() }} agent_module=agent_soc_manager agent-engine-deploy

# Deploy Tier 2 agent (incident responder specialist)
agent-engine-deploy-tier2: check-prereqs
    just -f {{ justfile() }} agent_module=agent_a2a_tier2 agent-engine-deploy

# Deploy Threat Hunter agent (proactive hunting specialist)
agent-engine-deploy-threat-hunter: check-prereqs
    just -f {{ justfile() }} agent_module=agent_a2a_threat_hunter agent-engine-deploy

# Deploy CTI Researcher agent (threat intelligence specialist)
agent-engine-deploy-cti-researcher: check-prereqs
    just -f {{ justfile() }} agent_module=agent_a2a_cti_researcher agent-engine-deploy

# Deploy Detection Engineer agent (detection lifecycle specialist)
agent-engine-deploy-detection-engineer: check-prereqs
    just -f {{ justfile() }} agent_module=agent_a2a_detection_engineer agent-engine-deploy
# Deploy agent engine and intelligently delete older versions
agent-engine-deploy-and-delete description="": check-prereqs
    {{ python }} {{ manage_agent_engine }} deploy --agent-module {{ agent_module }} {{ if description != "" { "--description " + quote(description) } else { "" } }}

# Test the deployed agent engine (use agent_module=agent_a2a_tier2 for Tier 2)
agent-engine-test query="":
    {{ python }} {{ manage_agent_engine }} test --agent-module {{ agent_module }} {{ if query != "" { "--query " + quote(query) } else { "" } }}

# Dump raw conversation history for a cloud session
agent-engine-session-dump session_id user_id="eval_user":
    {{ python }} {{ manage_agent_engine }} session-dump --agent-module {{ agent_module }} --user-id {{ user_id }} {{ session_id }}

# Pre-warm MCP server connections to reduce cold start latency
agent-engine-warmup: check-deploy
    {{ python }} {{ manage_agent_engine }} warmup

# Register agent with Gemini Enterprise Agent Platform (use force=true to force re-register)
gem-ent-register force="false": check-integration
    #!/usr/bin/env bash
    if [ "{{ force }}" = "true" ] || [ "{{ force }}" = "1" ]; then
        {{ python }} {{ manage_gem_ent }} register --force --env-file {{ env_file }}
    else
        {{ python }} {{ manage_gem_ent }} register --env-file {{ env_file }}
        echo "========================================"
        echo "REGISTRATION COMPLETE - Save this value to .env:"
        echo "========================================"
        echo "Check the output above for:"
        echo "  GEM_ENT_AGENT_ID=<numeric_id>"
        echo "========================================"
    fi

# Update existing Gemini Enterprise Agent Platform agent configuration
gem-ent-update: check-integration
    {{ python }} {{ manage_gem_ent }} update --env-file {{ env_file }}

# Verify Gemini Enterprise Agent Platform agent configuration and status
gem-ent-verify: check-integration
    {{ python }} {{ manage_gem_ent }} verify --env-file {{ env_file }}

# Delete agent from Gemini Enterprise Agent Platform (use force=true to delete without confirmation)
gem-ent-delete force="false":
    #!/usr/bin/env bash
    if [ "{{ force }}" = "true" ] || [ "{{ force }}" = "1" ]; then
        {{ python }} {{ manage_gem_ent }} delete --force --env-file {{ env_file }}
    else
        {{ python }} {{ manage_gem_ent }} delete --env-file {{ env_file }}
    fi

# Display Gemini Enterprise Agent Platform UI URL
gem-ent-url:
    {{ python }} {{ manage_gem_ent }} url --env-file {{ env_file }}

# Test Gemini Enterprise Agent Platform search functionality (use: just gem-ent-test "your query")
gem-ent-test query="":
    #!/usr/bin/env bash
    if [ -n "{{ query }}" ]; then
        {{ python }} {{ manage_gem_ent }} search --query {{ quote(query) }} --env-file {{ env_file }}
    else
        {{ python }} {{ manage_gem_ent }} search --env-file {{ env_file }}
    fi

# Ensure the Gemini Enterprise Agent Platform engine has a data store configured
gem-ent-datastore:
    {{ python }} {{ manage_gem_ent }} ensure-datastore --env-file {{ env_file }}

# Link deployed agent to Gemini Enterprise Agent Platform with OAuth
gem-ent-link-agent: check-integration
    @{{ python }} {{ manage_gem_ent }} link-agent --env-file {{ env_file }}
    @echo "========================================"
    @echo "AGENT LINK COMPLETE - Save this value to .env:"
    @echo "========================================"
    @echo "Check the output above for:"
    @echo "  GEM_ENT_AGENT_ID=<numeric_id>"
    @echo "========================================"

# Unlink agent from Gemini Enterprise Agent Platform (use agent_id for specific agent, force=true to skip confirmation)
gem-ent-unlink-agent agent_id="" force="false":
    #!/usr/bin/env bash
    ARGS=""
    if [ "{{ force }}" = "true" ] || [ "{{ force }}" = "1" ]; then
        ARGS="--force"
    fi
    if [ -n "{{ agent_id }}" ]; then
        ARGS="$ARGS --agent-id {{ quote(agent_id) }}"
    fi
    {{ python }} {{ manage_gem_ent }} unlink-agent $ARGS --env-file {{ env_file }}

# Update agent configuration in Gemini Enterprise Agent Platform
gem-ent-update-agent:
    {{ python }} {{ manage_gem_ent }} update-agent-config --env-file {{ env_file }}

# List all agents in Gemini Enterprise Agent Platform app
gem-ent-list-agents:
    {{ python }} {{ manage_gem_ent }} list-agents --env-file {{ env_file }}

# List all apps in Gemini Enterprise Agent Platform collection
gem-ent-list-apps:
    {{ python }} {{ manage_gem_ent }} list-apps --env-file {{ env_file }}

# Create a new Gemini Enterprise Agent Platform app (use: just gem-ent-create-app "My App" "SOLUTION_TYPE_SEARCH")
gem-ent-create-app app_name="" type="" data_store="" enable_chat="0":
    #!/usr/bin/env bash
    echo "Creating new Gemini Enterprise Agent Platform app..."
    echo "Options:"
    echo "  app_name='<name>' - App display name"
    echo "  type=<type> - Solution type"
    echo "  data_store=<id> - Data store ID to associate"
    echo "  enable_chat=1 - Enable chat features (for SOLUTION_TYPE_CHAT)"
    ARGS=""
    if [ -n "{{ app_name }}" ]; then
        ARGS="$ARGS --name {{ quote(app_name) }}"
    fi
    if [ -n "{{ type }}" ]; then
        ARGS="$ARGS --type {{ quote(type) }}"
    fi
    if [ -n "{{ data_store }}" ]; then
        ARGS="$ARGS --data-store {{ quote(data_store) }}"
    fi
    if [ "{{ enable_chat }}" = "1" ] || [ "{{ enable_chat }}" = "true" ]; then
        ARGS="$ARGS --enable-chat"
    fi
    {{ python }} {{ manage_gem_ent }} create-app $ARGS --env-file {{ env_file }}

# Create a new data store (use name, type, content, industry)
datastore-create name="" type="" content="" industry="":
    #!/usr/bin/env bash
    echo "Creating new data store..."
    echo "Options:"
    echo "  name='<name>' - Data store display name (default: datastore)"
    echo "  type=<type> - Solution type (default: SOLUTION_TYPE_SEARCH)"
    echo "  content=<config> - Content config (default: CONTENT_REQUIRED)"
    echo "  industry=<vertical> - Industry vertical (default: GENERIC)"
    ARGS=""
    if [ -n "{{ name }}" ]; then
        ARGS="$ARGS --name {{ quote(name) }}"
    fi
    if [ -n "{{ type }}" ]; then
        ARGS="$ARGS --type {{ quote(type) }}"
    fi
    if [ -n "{{ content }}" ]; then
        ARGS="$ARGS --content {{ quote(content) }}"
    fi
    if [ -n "{{ industry }}" ]; then
        ARGS="$ARGS --industry {{ quote(industry) }}"
    fi
    {{ python }} {{ manage_datastore }} create $ARGS --env-file {{ env_file }}

# List all data stores in the project
datastore-list:
    {{ python }} {{ manage_datastore }} list --env-file {{ env_file }}

# Get information about a specific data store (use datastore_id)
datastore-info datastore_id="":
    #!/usr/bin/env bash
    if [ -z "{{ datastore_id }}" ]; then
        echo "Error: datastore_id is required. Usage: just datastore-info <id>"
        exit 1
    fi
    {{ python }} {{ manage_datastore }} info "{{ datastore_id }}" --env-file {{ env_file }}

# Delete a data store (use datastore_id, force=true)
datastore-delete datastore_id="" force="false":
    #!/usr/bin/env bash
    if [ -z "{{ datastore_id }}" ]; then
        echo "Error: datastore_id is required. Usage: just datastore-delete <id>"
        exit 1
    fi
    if [ "{{ force }}" = "true" ] || [ "{{ force }}" = "1" ]; then
        {{ python }} {{ manage_datastore }} delete "{{ datastore_id }}" --force --env-file {{ env_file }}
    else
        {{ python }} {{ manage_datastore }} delete "{{ datastore_id }}" --env-file {{ env_file }}
    fi

# List all RAG corpora in the project
rag-list:
    {{ python }} {{ manage_rag }} list {{ verbose }} --env-file {{ env_file }}

# Get information about a specific RAG corpus (use rag_corpus_id)
rag-info rag_corpus_id="":
    #!/usr/bin/env bash
    if [ -z "{{ rag_corpus_id }}" ]; then
        echo "Error: rag_corpus_id is required. Usage: just rag-info <resource_name>"
        exit 1
    fi
    {{ python }} {{ manage_rag }} info "{{ rag_corpus_id }}" --env-file {{ env_file }}

# Create a new RAG corpus (use name, desc, embedding_model)
rag-create name desc="" embedding_model="":
    #!/usr/bin/env bash
    ARGS=""
    if [ -n "{{ desc }}" ]; then
        ARGS="$ARGS --description {{ quote(desc) }}"
    fi
    if [ -n "{{ embedding_model }}" ]; then
        ARGS="$ARGS --embedding-model {{ quote(embedding_model) }}"
    fi
    {{ python }} {{ manage_rag }} create "{{ name }}" $ARGS --env-file {{ env_file }}

# Delete a RAG corpus (use rag_corpus_id, force=true)
rag-delete rag_corpus_id="" force="false":
    #!/usr/bin/env bash
    if [ -z "{{ rag_corpus_id }}" ]; then
        echo "Error: rag_corpus_id is required. Usage: just rag-delete <resource_name>"
        exit 1
    fi
    if [ "{{ force }}" = "true" ] || [ "{{ force }}" = "1" ]; then
        {{ python }} {{ manage_rag }} delete "{{ rag_corpus_id }}" --force --env-file {{ env_file }}
    else
        {{ python }} {{ manage_rag }} delete "{{ rag_corpus_id }}" --env-file {{ env_file }}
    fi

# Import files from GCS to RAG corpus (use rag_corpus_id, gcs_uri, chunk_size, chunk_overlap, timeout)
rag-import rag_corpus_id="" gcs_uri="" chunk_size="" chunk_overlap="" timeout="":
    #!/usr/bin/env bash
    set -a; [ -f "{{env_file}}" ] && source "{{env_file}}"; set +a

    CORPUS="{{ rag_corpus_id }}"
    if [ -z "$CORPUS" ]; then
        CORPUS="$RAG_CORPUS_ID"
    fi

    if [ -z "$CORPUS" ]; then
        echo "Error: RAG_CORPUS_ID required. Set in .env or use: just rag-import <name>"
        exit 1
    fi

    ARGS=""
    if [ -n "{{ chunk_size }}" ]; then
        ARGS="$ARGS --chunk-size {{ quote(chunk_size) }}"
    fi
    if [ -n "{{ chunk_overlap }}" ]; then
        ARGS="$ARGS --chunk-overlap {{ quote(chunk_overlap) }}"
    fi
    if [ -n "{{ timeout }}" ]; then
        ARGS="$ARGS --timeout {{ quote(timeout) }}"
    fi

    if [ -n "{{ rag_corpus_id }}" ]; then
        if [ -z "{{ gcs_uri }}" ]; then
            echo "Error: gcs_uri is required when rag_corpus_id is provided. Usage: just rag-import <name> <gcs_uri>"
            exit 1
        fi
        echo "Importing file to RAG corpus..."
        echo "  Corpus: $CORPUS"
        echo "  File: {{ gcs_uri }}"
        {{ python }} {{ manage_rag }} import-files "$CORPUS" "{{ gcs_uri }}" $ARGS --env-file {{ env_file }}
    else
        echo "Importing all files from GCS_DEFAULT_BUCKET to RAG corpus from .env..."
        {{ python }} {{ manage_rag }} import-files $ARGS --env-file {{ env_file }}
    fi

# E2E Sync: Validate -> Rsync GCS -> Import RAG -> Prune Orphaned RAG Files
sync-runbooks rag_corpus_id="":
    #!/usr/bin/env bash
    ARGS=""
    if [ -n "{{ rag_corpus_id }}" ]; then
        ARGS="--corpus {{ quote(rag_corpus_id) }}"
    fi
    {{ python }} {{ manage_rag }} sync-runbooks $ARGS --env-file {{ env_file }}

# Validate local markdown runbooks (size, encoding, markdown blocks)
sync-runbooks-validate:
    {{ python }} {{ manage_rag }} validate-md --env-file {{ env_file }}

# Sync only valid local runbooks to GCS, deleting orphaned GCS files
sync-runbooks-gcs:
    {{ python }} {{ manage_rag }} sync-gcs --env-file {{ env_file }}

# Prune files from RAG Corpus that no longer exist in GCS
sync-runbooks-prune rag_corpus_id="":
    #!/usr/bin/env bash
    ARGS=""
    if [ -n "{{ rag_corpus_id }}" ]; then
        ARGS="{{ quote(rag_corpus_id) }}"
    fi
    {{ python }} {{ manage_rag }} prune-corpus $ARGS --env-file {{ env_file }}

# Upload local files to GCS (use: just bucket=bucket-name recursive=1 gcs-upload file1 file2)
gcs-upload *files:
    #!/usr/bin/env bash
    if [ -z "{{ files }}" ]; then
        echo "Error: files are required. Usage: just gcs-upload <file1> <file2>..."
        exit 1
    fi
    ARGS=""
    if [ -n "{{ bucket }}" ]; then
        ARGS="$ARGS --bucket {{ quote(bucket) }}"
    fi
    if [ -n "{{ path }}" ]; then
        ARGS="$ARGS --path {{ quote(path) }}"
    fi
    if [ "{{ recursive }}" = "1" ] || [ "{{ recursive }}" = "true" ]; then
        ARGS="$ARGS --recursive"
    fi
    if [ "{{ preserve_structure }}" = "1" ] || [ "{{ preserve_structure }}" = "true" ]; then
        ARGS="$ARGS --preserve-structure"
    fi
    if [ "{{ overwrite }}" = "1" ] || [ "{{ overwrite }}" = "true" ]; then
        ARGS="$ARGS --overwrite"
    fi
    {{ python }} {{ manage_gcs }} upload {{ files }} $ARGS --env-file {{ env_file }}

# List GCS buckets or files (use: just bucket=bucket-name prefix=path/ gcs-list)
gcs-list:
    #!/usr/bin/env bash
    ARGS=""
    if [ -n "{{ bucket }}" ]; then
        ARGS="$ARGS --bucket {{ quote(bucket) }}"
    fi
    if [ -n "{{ prefix }}" ]; then
        ARGS="$ARGS --prefix {{ quote(prefix) }}"
    fi
    {{ python }} {{ manage_gcs }} list $ARGS {{ verbose }} --env-file {{ env_file }}

# Delete files from GCS (use: just uri=gs://bucket/file gcs-delete OR just bucket=bucket prefix=path/ gcs-delete)
gcs-delete:
    #!/usr/bin/env bash
    ARGS=""
    if [ "{{ force }}" = "true" ] || [ "{{ force }}" = "1" ]; then
        ARGS="$ARGS --force"
    fi
    if [ "{{ dry_run }}" = "true" ] || [ "{{ dry_run }}" = "1" ]; then
        ARGS="$ARGS --dry-run"
    fi

    if [ -n "{{ uri }}" ]; then
        {{ python }} {{ manage_gcs }} delete "{{ uri }}" $ARGS --env-file {{ env_file }}
    elif [ -n "{{ bucket }}" ] && [ -n "{{ prefix }}" ]; then
        {{ python }} {{ manage_gcs }} delete --bucket "{{ bucket }}" --prefix "{{ prefix }}" $ARGS --env-file {{ env_file }}
    else
        echo "Error: Provide either uri=gs://... or both bucket=... and prefix=..."
        exit 1
    fi

# Validate files for RAG import
gcs-validate *files:
    #!/usr/bin/env bash
    if [ -z "{{ files }}" ]; then
        echo "Error: files are required. Usage: just gcs-validate <file1> <file2>..."
        exit 1
    fi
    {{ python }} {{ manage_gcs }} validate {{ files }} --env-file {{ env_file }}

# Generate GCS URIs for files (use: just bucket=bucket-name prefix=path/ gcs-uri)
gcs-uri output="":
    #!/usr/bin/env bash
    if [ -z "{{ bucket }}" ]; then
        echo "Error: bucket is required. Usage: just bucket=bucket-name gcs-uri"
        exit 1
    fi
    ARGS=""
    if [ -n "{{ prefix }}" ]; then
        ARGS="$ARGS --prefix {{ quote(prefix) }}"
    fi
    if [ -n "{{ output }}" ]; then
        ARGS="$ARGS --output {{ quote(output) }}"
    fi
    {{ python }} {{ manage_gcs }} uri --bucket "{{ bucket }}" $ARGS --env-file {{ env_file }}

# Create a new GCS bucket (use: just bucket=bucket-name location=us-central1 gcs-bucket-create)
gcs-bucket-create:
    #!/usr/bin/env bash
    if [ -z "{{ bucket }}" ]; then
        echo "Error: bucket is required. Usage: just bucket=bucket-name gcs-bucket-create"
        exit 1
    fi
    ARGS=""
    if [ -n "{{ location }}" ]; then
        ARGS="$ARGS --location {{ quote(location) }}"
    fi
    if [ -n "{{ storage_class }}" ]; then
        ARGS="$ARGS --storage-class {{ quote(storage_class) }}"
    fi
    {{ python }} {{ manage_gcs }} bucket-create "{{ bucket }}" $ARGS --env-file {{ env_file }}

# Get information about a GCS bucket (use: just bucket=bucket-name gcs-bucket-info)
gcs-bucket-info:
    #!/usr/bin/env bash
    if [ -z "{{ bucket }}" ]; then
        echo "Error: bucket is required. Usage: just bucket=bucket-name gcs-bucket-info"
        exit 1
    fi
    {{ python }} {{ manage_gcs }} bucket-info "{{ bucket }}" --env-file {{ env_file }}

# Verify complete Vertex AI setup (APIs, auth, permissions)
vertex-ai-verify:
    {{ python }} {{ manage_vertex_ai }} verify --env-file {{ env_file }}

# Enable all required Vertex AI APIs
vertex-ai-enable-apis:
    {{ python }} {{ manage_vertex_ai }} enable-apis --env-file {{ env_file }}

# Display quota information for Vertex AI services
vertex-ai-quota:
    {{ python }} {{ manage_vertex_ai }} check-quota --env-file {{ env_file }}

# Grant required roles to Google-managed service agents (see docs/setup.md IAM section)
iam-setup dry_run="false":
    {{ python }} manage.py iam setup {{ if dry_run == "true" { "--dry-run" } else { "" } }}

# Verify service-agent role grants
iam-verify:
    {{ python }} manage.py iam verify

# List current IAM roles relevant to the platform
iam-list-roles:
    {{ python }} manage.py iam list-roles

# List and discover available Gemini models from Google GenAI
models-list:
    {{ python }} {{ manage_models }} list --env-file {{ env_file }}

# Validate configured agent models against what the project can actually use
models-validate:
    {{ python }} {{ manage_models }} validate --env-file {{ env_file }}

# Interactive OAuth client setup from client_secret.json (use: just client_secret=path/to/client_secret.json oauth-setup)
oauth-setup:
    #!/usr/bin/env bash
    if [ -z "{{ client_secret }}" ]; then
        echo "Error: client_secret is required. Usage: just client_secret=path/to/client_secret.json oauth-setup"
        exit 1
    fi
    {{ python }} {{ manage_oauth }} setup "{{ client_secret }}" --env-file {{ env_file }}

# Create OAuth authorization in Discovery Engine
oauth-create-auth:
    @{{ python }} {{ manage_oauth }} create-auth --env-file {{ env_file }}
    @echo "========================================"
    @echo "OAUTH SETUP COMPLETE - Save this value to .env:"
    @echo "========================================"
    @echo "Check the output above for:"
    @echo "  OAUTH_AUTH_ID=<auth_id>"
    @echo "========================================"

# Check OAuth authorization status
oauth-verify:
    {{ python }} {{ manage_oauth }} verify --env-file {{ env_file }}

# Remove OAuth authorization (use force=true to delete without confirmation)
oauth-delete force="false":
    #!/usr/bin/env bash
    if [ "{{ force }}" = "true" ] || [ "{{ force }}" = "1" ]; then
        {{ python }} {{ manage_oauth }} delete --force --env-file {{ env_file }}
    else
        {{ python }} {{ manage_oauth }} delete --env-file {{ env_file }}
    fi

# ============================================================================
# Gemini Enterprise User Licenses
# ============================================================================

# List all Gemini Enterprise user licenses (use args="--json" for JSON output)
licenses-list args="":
    {{ python }} {{ manage_licenses }} list {{ args }} --env-file {{ env_file }}

# List available Gemini Enterprise license configs (subscriptions)
licenses-configs:
    {{ python }} {{ manage_licenses }} list-configs --env-file {{ env_file }}

# Assign Gemini Enterprise licenses to users (use users="email1 email2", subscription="subscription_id")
licenses-assign users subscription:
    {{ python }} {{ manage_licenses }} assign {{ users }} --subscription "{{ subscription }}" --env-file {{ env_file }}

# Remove user licenses (use users="email1 email2", keep_entry="false")
licenses-remove users keep_entry="false":
    {{ python }} {{ manage_licenses }} remove {{ users }} {{ if keep_entry == "true" { "--keep-entry" } else { "" } }} --env-file {{ env_file }}

# Upload Chronicle service account to Secret Manager (use creds=/path/to/sa.json for different account)
secret-upload:
    #!/usr/bin/env bash
    ARGS=""
    if [ -n "{{ creds }}" ]; then
        ARGS="--credentials {{ quote(creds) }}"
    fi
    {{ python }} {{ manage_secret }} upload --env-file {{ env_file }} $ARGS

# Upload Chronicle service account to Secret Manager (skip confirmation, use creds=/path/to/sa.json)
secret-upload-force:
    #!/usr/bin/env bash
    ARGS="--force"
    if [ -n "{{ creds }}" ]; then
        ARGS="$ARGS --credentials {{ quote(creds) }}"
    fi
    {{ python }} {{ manage_secret }} upload --env-file {{ env_file }} $ARGS

# Verify Secret Manager access to Chronicle service account (use creds=/path/to/sa.json)
secret-verify:
    #!/usr/bin/env bash
    ARGS=""
    if [ -n "{{ creds }}" ]; then
        ARGS="--credentials {{ quote(creds) }}"
    fi
    {{ python }} {{ manage_secret }} verify --env-file {{ env_file }} $ARGS

# Sync all agent secrets (SOAR, GTI, DBs) from .env to Secret Manager (use creds=/path/to/sa.json for different account)
secret-sync:
    #!/usr/bin/env bash
    ARGS=""
    if [ -n "{{ creds }}" ]; then
        ARGS="--credentials {{ quote(creds) }}"
    fi
    {{ python }} {{ manage_secret }} sync --env-file {{ env_file }} $ARGS

# Sync all agent secrets from .env to Secret Manager (skip confirmation, use creds=/path/to/sa.json)
secret-sync-force:
    #!/usr/bin/env bash
    ARGS="--force"
    if [ -n "{{ creds }}" ]; then
        ARGS="$ARGS --credentials {{ quote(creds) }}"
    fi
    {{ python }} {{ manage_secret }} sync --env-file {{ env_file }} $ARGS

# List all Agent Engine instances
agent-engine-list:
    {{ python }} {{ manage_agent_engine }} list {{ verbose }}

# Delete Agent Engine instance by index (use: just index=1 agent-engine-delete-by-index, add force=true to skip confirmation)
agent-engine-delete-by-index:
    #!/usr/bin/env bash
    if [ -z "{{ index }}" ]; then
        echo "Error: index is required. Usage: just index=1 agent-engine-delete-by-index"
        exit 1
    fi
    ARGS=""
    if [ "{{ force }}" = "true" ] || [ "{{ force }}" = "1" ]; then
        ARGS="--force"
    fi
    {{ python }} {{ manage_agent_engine }} delete --index "{{ index }}" $ARGS

# Delete Agent Engine instance by resource name (use: just resource=... agent-engine-delete-by-resource, add force=true to skip confirmation)
agent-engine-delete-by-resource:
    #!/usr/bin/env bash
    if [ -z "{{ resource }}" ]; then
        echo "Error: resource is required. Usage: just resource=projects/.../reasoningEngines/... agent-engine-delete-by-resource"
        exit 1
    fi
    ARGS=""
    if [ "{{ force }}" = "true" ] || [ "{{ force }}" = "1" ]; then
        ARGS="--force"
    fi
    {{ python }} {{ manage_agent_engine }} delete --resource "{{ resource }}" $ARGS

# Create a new Agent Engine instance (same as deploy)
agent-engine-create description="": check-prereqs
    {{ python }} {{ manage_agent_engine }} create --agent-module {{ agent_module }} {{ if description != "" { "--description " + quote(description) } else { "" } }}

# Create Agent Engine with debug logging enabled
agent-engine-create-debug description="": check-prereqs
    {{ python }} {{ manage_agent_engine }} create --agent-module {{ agent_module }} --debug {{ if description != "" { "--description " + quote(description) } else { "" } }}

# Create Agent Engine without running the test
agent-engine-create-no-test description="": check-prereqs
    {{ python }} {{ manage_agent_engine }} create --agent-module {{ agent_module }} --no-test {{ if description != "" { "--description " + quote(description) } else { "" } }}

# Get logs for a specific agent engine (requires: AGENT_ENGINE_RESOURCE_NAME in .env)
agent-engine-logs:
    #!/usr/bin/env bash
    set -a; [ -f "{{env_file}}" ] && source "{{env_file}}"; set +a
    if [ -z "$AGENT_ENGINE_RESOURCE_NAME" ]; then
        echo "Error: AGENT_ENGINE_RESOURCE_NAME is required. Set it in your {{env_file}} file or run agent-engine-deploy first."
        exit 1
    fi
    ENGINE_ID=$(echo "$AGENT_ENGINE_RESOURCE_NAME" | rev | cut -d'/' -f1 | rev)
    gcloud logging read "resource.labels.reasoning_engine_id=\"$ENGINE_ID\"" \
        --project="$GCP_PROJECT_ID" \
        --format="table(timestamp,severity,textPayload)" \
        --freshness=10m \
        --order=asc

# Redeploy the agent engine
agent-engine-redeploy description="": agent-engine-deploy
    @echo "Agent engine redeployment completed successfully!"

# Update Gemini Enterprise Agent Platform configuration
gem-ent-redeploy: gem-ent-update
    @echo "Gemini Enterprise Agent Platform configuration update completed successfully!"

# Redeploy agent engine and update Gemini Enterprise Agent Platform
redeploy-all: agent-engine-deploy gem-ent-update
    @echo "Full redeployment completed successfully!"

# Complete OAuth setup (create auth and verify)
oauth-workflow: oauth-create-auth oauth-verify
    @echo "OAuth authorization setup completed successfully!"

# Deploy agent with OAuth and link to Gemini Enterprise Agent Platform
full-deploy-with-oauth: setup agent-engine-deploy oauth-workflow gem-ent-link-agent
    @echo "Full deployment with OAuth completed successfully!"

# Check status of Gemini Enterprise Agent Platform registration
status: gem-ent-verify
    @echo "Status check completed!"

# List agents and instruct how to clean up old instances
cleanup: agent-engine-list
    @echo "Use the agent index numbers shown above with 'just index=<number> agent-engine-delete-by-index' to clean up"

# Run native Google ADK evaluation CLI with criteria and rubrics
adk-eval agent="test_agents/soc_triage_agent" evalset="test_agents/soc_triage_agent/soc_triage_evalset.json" config="test_agents/soc_triage_agent/eval_config.json":
    #!/usr/bin/env bash
    set -a; [ -f "{{env_file}}" ] && source "{{env_file}}"; set +a
    export GOOGLE_API_USE_MTLS_ENDPOINT="never"
    export GOOGLE_API_USE_CLIENT_CERTIFICATE="false"
    export GOOGLE_GENAI_USE_VERTEXAI="TRUE"
    export GOOGLE_CLOUD_PROJECT="${GOOGLE_CLOUD_PROJECT:-$GCP_PROJECT_ID}"
    export GOOGLE_CLOUD_LOCATION="${GOOGLE_CLOUD_LOCATION:-${GCP_LOCATION:-us-central1}}"
    ADK_BIN="{{ if path_exists('.venv/bin/adk') == 'true' { '.venv/bin/adk' } else if path_exists('venv/bin/adk') == 'true' { 'venv/bin/adk' } else { 'adk' } }}"
    $ADK_BIN eval "{{agent}}" "{{evalset}}" --config_file_path "{{config}}" --print_detailed_results

# Run programmatic ADK evaluation runner via Python API
adk-eval-py agent="test_agents.soc_triage_agent" evalset="test_agents/soc_triage_agent/soc_triage_evalset.json" config="test_agents/soc_triage_agent/eval_config.json":
    #!/usr/bin/env bash
    set -a; [ -f "{{env_file}}" ] && source "{{env_file}}"; set +a
    export GOOGLE_API_USE_MTLS_ENDPOINT="never"
    export GOOGLE_API_USE_CLIENT_CERTIFICATE="false"
    export GOOGLE_GENAI_USE_VERTEXAI="TRUE"
    export GOOGLE_CLOUD_PROJECT="${GOOGLE_CLOUD_PROJECT:-$GCP_PROJECT_ID}"
    export GOOGLE_CLOUD_LOCATION="${GOOGLE_CLOUD_LOCATION:-${GCP_LOCATION:-us-central1}}"
    {{ python }} test_adk_evals.py --agent-module "{{agent}}" --evalset "{{evalset}}" --config "{{config}}"

# Run all agent evaluations
eval:
    @echo "Running all evalsets..."
    {{ python }} -m google.adk.cli eval {{ agent_module }} evalsets/

# Run basic operations evalset
eval-basic:
    {{ python }} -m google.adk.cli eval {{ agent_module }} evalsets/soc_basic.evalset.json

# Run CTI research evalset
eval-cti:
    {{ python }} -m google.adk.cli eval {{ agent_module }} evalsets/cti_research.evalset.json

# Run custom CTI Researcher evaluation against the deployed cloud agent
test-eval-cti:
    {{ python }} {{ manage_eval }} run -f evalsets/cti_research.evalset.json

# Run custom Detection Engineer evaluation against the deployed cloud agent
test-eval-detection:
    {{ python }} {{ manage_eval }} run -f evalsets/detection_engineering.evalset.json

# Run custom Threat Hunter evaluation against the deployed cloud agent
test-eval-hunt:
    {{ python }} {{ manage_eval }} run -f evalsets/threat_hunting.evalset.json

# Run custom Tier 2 Responder evaluation against the deployed cloud agent
test-eval-response:
    {{ python }} {{ manage_eval }} run -f evalsets/incident_response.evalset.json

# Run custom evaluation for a specific evalset file against its deployed cloud agent (use file=path/to/file)
test-eval file:
    {{ python }} {{ manage_eval }} run -f {{ file }}

# Run Tier 1 triage evalset
eval-tier1:
    {{ python }} -m google.adk.cli eval {{ agent_module }} evalsets/tier1_triage.evalset.json

# Run multi-specialist evalset
alias eval-multi := eval-tier2

# Run multi-specialist (Tier 2) evalset
eval-tier2:
    {{ python }} -m google.adk.cli eval {{ agent_module }} evalsets/multi_specialist.evalset.json

# Run all 7 evaluation sets sequentially (serialized for gRPC stability)
test-eval-all:
    {{ python }} {{ manage_eval }} run-all --dir evalsets --concurrency 3

# Compare evaluation runs and view deltas (use evalset=id)
test-compare evalset:
    {{ python }} {{ manage_eval }} compare {{ evalset }}

# ============================================================================
# agents-cli Submodule Wrappers
# ============================================================================

# Run any command via the agents-cli submodule (e.g. just agents-cli eval run)
agents-cli *args:
    PYTHONPATH=".:external/agents-cli/src" {{ python }} -m google.agents.cli.main {{ args }}

# Run agents-cli evaluations
agents-cli-eval *args:
    PYTHONPATH=".:external/agents-cli/src" {{ python }} -m google.agents.cli.main eval {{ args }}

# Synthesize multi-turn evaluation datasets with agents-cli
agents-cli-dataset *args:
    PYTHONPATH=".:external/agents-cli/src" {{ python }} -m google.agents.cli.main eval dataset {{ args }}

# Analyze evaluation failure clusters with agents-cli
agents-cli-analyze *args:
    PYTHONPATH=".:external/agents-cli/src" {{ python }} -m google.agents.cli.main eval analyze {{ args }}

# Optimize agent prompts using agents-cli GEPA framework
agents-cli-optimize *args:
    PYTHONPATH=".:external/agents-cli/src" {{ python }} -m google.agents.cli.main eval optimize {{ args }}


# Profile agent latency (single run per query)
profile-latency:
    {{ python }} test_scripts/profile_latency.py

# Profile latency with multiple runs (use runs=N)
profile-latency-runs:
    #!/usr/bin/env bash
    RUNS_VAL="{{ runs }}"
    if [ -z "$RUNS_VAL" ]; then
        RUNS_VAL="3"
    fi
    {{ python }} test_scripts/profile_latency.py --runs "$RUNS_VAL"

# Profile RAG query latency only
profile-latency-rag:
    {{ python }} test_scripts/profile_latency.py --query-type rag

# Profile CTI query latency only
profile-latency-cti:
    {{ python }} test_scripts/profile_latency.py --query-type cti

# Profile Tier 1 query latency only
profile-latency-tier1:
    {{ python }} test_scripts/profile_latency.py --query-type tier1

# Check if required environment variables are set
check-env:
    #!/usr/bin/env bash
    if [ ! -f "{{env_file}}" ]; then
        echo "Error: {{env_file}} not found. Run 'just setup' first."
        exit 1
    fi
    echo "Environment file {{env_file}} exists"

# Run code linting (if available)
lint:
    #!/usr/bin/env bash
    if command -v ruff >/dev/null 2>&1; then
        echo "Running ruff linting..."
        ruff check .
    elif command -v flake8 >/dev/null 2>&1; then
        echo "Running flake8 linting..."
        flake8 .
    else
        echo "No linter available (install ruff or flake8)"
    fi

# Format code (if available)
format:
    #!/usr/bin/env bash
    if command -v ruff >/dev/null 2>&1; then
        echo "Running ruff formatting..."
        ruff format .
    elif command -v black >/dev/null 2>&1; then
        echo "Running black formatting..."
        black .
    else
        echo "No formatter available (install ruff or black)"
    fi

# Run pre-commit hooks across all files
pre-commit:
    #!/usr/bin/env bash
    if command -v pre-commit >/dev/null 2>&1; then
        pre-commit run --all-files
    elif command -v uvx >/dev/null 2>&1; then
        uvx pre-commit run --all-files
    else
        echo "Error: Neither pre-commit nor uvx is available"
        exit 1
    fi

# Harvest and enrich investigations and detections from Chronicle SIEM
harvest: harvest-investigations harvest-detections

# Harvest and enrich investigations from Chronicle SIEM
harvest-investigations:
    {{ python }} {{ manage_harvest }} investigations

# Harvest and enrich alerting detections from Chronicle SIEM
harvest-detections:
    {{ python }} {{ manage_harvest }} detections

# Recreate the Elasticsearch index (deletes existing index first)
elastic-create:
    {{ python }} {{ manage_elastic }} create --env-file {{ env_file }}

# Sync local runbooks into Elasticsearch (use recreate="true" to recreate first)
elastic-sync recreate="false":
    {{ python }} {{ manage_elastic }} sync {{ if recreate == "true" { "--recreate" } else { "" } }} --env-file {{ env_file }}

# Search the Elasticsearch runbooks index (use: query="malware response" limit="3")
elastic-search query limit="3":
    {{ python }} {{ manage_elastic }} search {{ quote(query) }} --limit {{ limit }} --env-file {{ env_file }}

# Show details about the Elasticsearch index
elastic-info:
    {{ python }} {{ manage_elastic }} info --env-file {{ env_file }}

# Test the connection to the Neo4j database
neo4j-test:
    {{ python }} {{ manage_neo4j }} test-connection --env-file {{ env_file }}

# Ingest the flat knowledge graph JSON into Neo4j
neo4j-ingest:
    {{ python }} {{ manage_neo4j }} ingest --env-file {{ env_file }}

# Recalculate the threat graph from harvested investigations
neo4j-recalc:
    {{ python }} {{ manage_neo4j }} recalc

# Recalculate and ingest the threat graph into Neo4j
neo4j-sync: neo4j-recalc neo4j-ingest


# Clear all data in the Neo4j database (force=true to skip confirmation)
neo4j-clear force="false":
    {{ python }} {{ manage_neo4j }} clear {{ if force == "true" { "--force" } else { "" } }} --env-file {{ env_file }}

# Start a local Neo4j database container using Podman
neo4j-start:
    podman run -d --name neo4j_soc \
        -p 7474:7474 -p 7687:7687 \
        -e NEO4J_AUTH=neo4j/password \
        -v neo4j_data:/data:Z \
        -v neo4j_logs:/logs:Z \
        neo4j:5.20.0-community

# Stop and remove the local Neo4j database container
neo4j-stop:
    podman stop neo4j_soc && podman rm neo4j_soc

# Deploy Neo4j Database on a GCE VM with Firewall Rules configured
neo4j-gce-deploy:
    @test -n "$NEO4J_ALLOWED_CIDR" || { echo "ERROR: set NEO4J_ALLOWED_CIDR to the CIDR allowed to reach Neo4j (e.g. 203.0.113.0/24)."; echo "Refusing to open Bolt/Browser to 0.0.0.0/0 -- an internet-exposed Neo4j with password auth gets scanned within hours."; exit 1; }
    @echo "Creating GCP Firewall Rule: allow-neo4j-bolt (source: $NEO4J_ALLOWED_CIDR)..."
    -gcloud compute firewall-rules create allow-neo4j-bolt \
        --project=$GCP_PROJECT_ID \
        --direction=INGRESS \
        --priority=1000 \
        --network=default \
        --action=ALLOW \
        --rules=tcp:7687,tcp:7474 \
        --source-ranges=$NEO4J_ALLOWED_CIDR \
        --target-tags=neo4j-server
    @echo "Deploying GCE VM instance: neo4j-soc-db..."
    gcloud compute instances create neo4j-soc-db \
        --project=$GCP_PROJECT_ID \
        --zone=$NEO4J_VM_ZONE \
        --machine-type=e2-medium \
        --network-interface=network-tier=PREMIUM,subnet=default \
        --tags=neo4j-server \
        --metadata=neo4j-password=$NEO4J_PASSWORD \
        --metadata-from-file=startup-script=gce/startup_neo4j.sh

# Test connection to AlloyDB / PostgreSQL database
alloydb-test:
    {{ python }} {{ manage_alloydb }} test-connection --env-file {{ env_file }}

# Initialize AlloyDB schema, tables, extensions, and indexes
alloydb-init recreate="false":
    {{ python }} {{ manage_alloydb }} init-schema {{ if recreate == "true" { "--recreate" } else { "" } }} --env-file {{ env_file }}

# Ingest harvested detection reports and investigations into AlloyDB
alloydb-ingest recreate="false" batch_size="50":
    {{ python }} {{ manage_alloydb }} ingest {{ if recreate == "true" { "--recreate" } else { "" } }} --batch-size {{ batch_size }} --env-file {{ env_file }}

# Generate Vertex AI 768-dim vector embeddings for all detection reports in AlloyDB
alloydb-embed force="false" batch_size="10":
    {{ python }} {{ manage_alloydb }} embed {{ if force == "true" { "--force" } else { "" } }} --batch-size {{ batch_size }} --env-file {{ env_file }}

# Search harvested detection reports in AlloyDB (keyword or full-text)
alloydb-search query limit="5":
    {{ python }} {{ manage_alloydb }} search {{ quote(query) }} --limit {{ limit }} --env-file {{ env_file }}

# Semantic vector similarity search in AlloyDB via text-embedding-004
alloydb-search-semantic query limit="5":
    {{ python }} {{ manage_alloydb }} search {{ quote(query) }} --semantic --limit {{ limit }} --env-file {{ env_file }}

# Find similar historical investigations using multi-modal composite scoring with profiles
alloydb-find-similar id limit="5" profile="balanced":
    {{ python }} {{ manage_alloydb }} find-similar {{ id }} --profile {{ profile }} --limit {{ limit }} --explain --env-file {{ env_file }}

# Generate a comprehensive Markdown investigation similarity report with AI threat synthesis
alloydb-report id limit="5" profile="threat-hunt" ai="true":
    {{ python }} {{ manage_alloydb }} report {{ id }} --profile {{ profile }} --limit {{ limit }} {{ if ai == "true" { "--ai" } else { "--no-ai" } }} --env-file {{ env_file }}

# List all available similarity scoring profiles in AlloyDB
alloydb-profiles:
    {{ python }} {{ manage_alloydb }} profiles

# Show statistics and metadata about detection reports in AlloyDB
alloydb-info:
    {{ python }} {{ manage_alloydb }} info --env-file {{ env_file }}

# Clear all detection reports from AlloyDB (force=true to skip confirmation)
alloydb-clear force="false":
    {{ python }} {{ manage_alloydb }} clear {{ if force == "true" { "--force" } else { "" } }} --env-file {{ env_file }}

# Start a local AlloyDB/PostgreSQL container using Podman
alloydb-start:
    {{ python }} {{ manage_alloydb }} start

# Stop and remove the local AlloyDB/PostgreSQL container
alloydb-stop:
    {{ python }} {{ manage_alloydb }} stop

# Deploy dedicated AlloyDB-grounded Agent Engine instance with unique name
agent-engine-deploy-alloydb display_name="SOC Manager (AlloyDB)": check-prereqs
    {{ python }} {{ manage_agent_engine }} create --agent-module agent_soc_manager --display-name {{ quote(display_name) }} --output-var-name AGENT_ENGINE_ALLOYDB_RESOURCE_NAME
    @echo "========================================"
    @echo "AlloyDB Agent deployment complete"
    @echo "========================================"

# Register dedicated AlloyDB Agent with Gemini Enterprise Agent Platform (GEAP)
gem-ent-register-alloydb display_name="SOC Manager (AlloyDB)": check-prereqs
    {{ python }} {{ manage_gem_ent }} link-agent \
        --display-name {{ quote(display_name) }} \
        --description "SOC Manager grounded with Google Cloud AlloyDB historical detection reports, similarity engine, and SIEM/SOAR tools" \
        --tool-description "Multi-modal SOC investigation, historical detection reports grounding, and threat triage" \
        --reasoning-engine {{ env_var('AGENT_ENGINE_ALLOYDB_RESOURCE_NAME') }} \
        --output-var-name GEM_ENT_ALLOYDB_AGENT_ID \
        --env-file {{ env_file }}
    @echo "========================================"
    @echo "AlloyDB Agent registered with Gemini Enterprise"
    @echo "========================================"

# Run a local-vs-cloud environment parity audit for a campaign
parity-audit uuid: check-prereqs
    {{ python }} installation_scripts/audit_environment_parity.py {{ uuid }}

# ---------------------------------------------------------------------------
# Back-compat aliases for the Gemini Enterprise rebrand (issue #36).
# The agentspace-* names still work; gem-ent-* is canonical.
# ---------------------------------------------------------------------------
alias agentspace-register := gem-ent-register
alias agentspace-update := gem-ent-update
alias agentspace-verify := gem-ent-verify
alias agentspace-delete := gem-ent-delete
alias agentspace-url := gem-ent-url
alias agentspace-test := gem-ent-test
alias agentspace-datastore := gem-ent-datastore
alias agentspace-link-agent := gem-ent-link-agent
alias agentspace-unlink-agent := gem-ent-unlink-agent
alias agentspace-update-agent := gem-ent-update-agent
# ============================================================================
# ChatOps Native Chat App (issue #62)
# ============================================================================

# List available ChatOps card templates
chatops-list:
    {{ python }} manage.py chatops list --env-file {{ env_file }}

# Send a specific ChatOps card to test delivery (webhook or chat_app mode)
chatops-test card:
    {{ python }} manage.py chatops test {{ card }} --env-file {{ env_file }}

# Deploy the native Chat App handler (events + worker + legacy action) to Cloud Run
chatops-deploy-app:
    {{ python }} manage.py chatops deploy-app --env-file {{ env_file }}

# Create the Cloud Tasks queue that decouples card clicks from agent latency
chatops-create-queue:
    {{ python }} manage.py chatops create-queue --env-file {{ env_file }}

# Print the one-time Google Chat App registration steps
chatops-registration-guide:
    {{ python }} manage.py chatops registration-guide

# Verify the environment is complete for the configured CHATOPS_MODE
chatops-verify:
    {{ python }} manage.py chatops verify-config --env-file {{ env_file }}

alias agentspace-list-agents := gem-ent-list-agents
alias agentspace-list-apps := gem-ent-list-apps
alias agentspace-create-app := gem-ent-create-app
alias agentspace-redeploy := gem-ent-redeploy
alias agentspace-register-alloydb := gem-ent-register-alloydb

# ============================================================================
# Ambient Quality Agent (AQuA) Outer-Loop Diagnostics (issue #121 / HYP-007)
# ============================================================================

# Initialize AQuA sidecar configuration with frontmatter-stripped docs/aqua_goal.md
aqua-init source_dir="./agent_soc_manager":
    {{ python }} {{ manage_aqua }} init --agent-source-dir {{ source_dir }} --env-file {{ env_file }}

# Snapshot current agent source (Revision N) and deploy AQuA sidecar
aqua-deploy:
    {{ python }} {{ manage_aqua }} deploy --agent-module {{ agent_module }}

# Trigger an AQuA outer-loop analysis run over production traces
aqua-run start_time="-24h" eval_config="aqua/eval_config.yaml":
    {{ python }} {{ manage_aqua }} run --start-time {{ quote(start_time) }} --eval-config {{ eval_config }}

# Launch the AQuA visualization UI
aqua-ui:
    {{ python }} {{ manage_aqua }} ui

# Promote a failing AQuA production insight into evalsets/aqua_regressions.evalset.json
aqua-promote-insight insight_id insights_file="aqua/insights.json":
    {{ python }} scripts/promote_aqua_insight.py --insight-id {{ quote(insight_id) }} --insights-file {{ insights_file }}

# ============================================================================
# Public Repository Secret & Internal-Jargon Hygiene Gates
# ============================================================================

# Scan all Git-tracked files for secrets, Terraform state/tfvars, and internal jargon
security-hygiene:
    {{ python }} scripts/check_public_repo_hygiene.py --all-tracked

# Audit commit messages and added diff lines across a branch range before opening a PR
security-hygiene-range rev_range="origin/main..HEAD":
    {{ python }} scripts/check_public_repo_hygiene.py --git-range {{ quote(rev_range) }}

# ============================================================================
# Static Documentation Site (Sphinx + MyST + PyData WCAG 2.1 AA)
# ============================================================================

# Install pinned Sphinx documentation dependencies into the active Python environment
docs-install:
    {{ python }} -m pip install -r requirements-docs.txt

# Build the Sphinx HTML documentation site strictly (warnings treated as errors)
docs-build:
    {{ python }} -m sphinx -W --keep-going -b html docs docs/_build/html
    touch docs/_build/html/.nojekyll

# Build and serve the Sphinx HTML documentation site locally on port 8000
docs-serve port="8000": docs-build
    {{ python }} -m http.server {{ port }} --bind 127.0.0.1 --directory docs/_build/html

# Audit built Sphinx HTML pages against WCAG 2.1 Level AA (dark + light modes) with Playwright and axe-core
docs-a11y: docs-build
    {{ python }} scripts/verify_docs_accessibility.py --html-dir docs/_build/html

# Remove generated Sphinx build artifacts
docs-clean:
    rm -rf docs/_build

# ============================================================================
# Governed SecOps Multi-Agent Infrastructure (Agent Gateway + A2A + Auth Manager)
# ============================================================================

# Package deterministic source archives for one or all governed SecOps agents
governance-package agent="all":
    #!/usr/bin/env bash
    set -euo pipefail
    RAW={{ quote(agent) }}
    bash scripts/governance/package_agent.sh "${RAW#agent=}"

# Generate A2A AgentCard JSON files into terraform/agentcards/
governance-cards:
    {{ python }} scripts/governance/gen_agent_cards.py

# Initialize Terraform providers in terraform/ (pass bucket="<BUCKET>" [prefix="<PREFIX>"] [migrate="true"] to configure a GCS remote state backend)
governance-init arg1="" arg2="" arg3="":
    #!/usr/bin/env bash
    set -euo pipefail
    BUCKET={{ quote(bucket) }}
    PREFIX={{ quote(prefix) }}
    MIGRATE={{ quote(migrate) }}
    for raw in {{ quote(arg1) }} {{ quote(arg2) }} {{ quote(arg3) }}; do
        [ -z "$raw" ] && continue
        case "$raw" in
            bucket=*) BUCKET="${raw#bucket=}" ;;
            prefix=*) PREFIX="${raw#prefix=}" ;;
            migrate=*) MIGRATE="${raw#migrate=}" ;;
            *)
                if [ -z "$BUCKET" ]; then
                    BUCKET="$raw"
                else
                    echo "Error: unexpected governance-init argument '$raw'." >&2
                    exit 1
                fi
                ;;
        esac
    done
    if [ -z "$PREFIX" ]; then
        PREFIX="agentic-soc-governance/default"
    fi
    if [ -n "$BUCKET" ]; then
        if [[ ! "$BUCKET" =~ ^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$ ]]; then
            echo "Error: invalid GCS bucket name '$BUCKET'." >&2
            exit 1
        fi
        if [[ ! "$PREFIX" =~ ^[A-Za-z0-9._/-]+$ ]] || [[ "$PREFIX" == *".."* ]]; then
            echo "Error: invalid GCS backend prefix '$PREFIX'." >&2
            exit 1
        fi
        printf '# Generated by just governance-init (git-ignored)\nterraform {\n  backend "gcs" {\n    bucket = "%s"\n    prefix = "%s"\n  }\n}\n' "$BUCKET" "$PREFIX" > terraform/backend.tf
        echo "Wrote terraform/backend.tf (bucket=$BUCKET, prefix=$PREFIX)"
    fi
    INIT_ARGS=()
    if [ "$MIGRATE" = "true" ] || [ "$MIGRATE" = "1" ]; then
        INIT_ARGS+=("-migrate-state")
    fi
    terraform -chdir=terraform init "${INIT_ARGS[@]}"

# Validate Terraform configuration after packaging and card generation
governance-validate: governance-package governance-cards
    terraform -chdir=terraform validate

# Run terraform plan against the governed SecOps stack (pass env="<name>" to load terraform/environments/<name>.tfvars)
governance-plan arg1="": governance-package governance-cards
    #!/usr/bin/env bash
    set -euo pipefail
    ENV_NAME={{ quote(env) }}
    RAW={{ quote(arg1) }}
    if [ -n "$RAW" ]; then
        ENV_NAME="${RAW#env=}"
    fi
    if [ -n "$ENV_NAME" ]; then
        if [[ ! "$ENV_NAME" =~ ^[A-Za-z0-9_-]+$ ]]; then
            echo "Error: invalid environment name '$ENV_NAME' (expected alphanumeric, '_' or '-')." >&2
            exit 1
        fi
        VAR_FILE="terraform/environments/${ENV_NAME}.tfvars"
        if [ ! -f "$VAR_FILE" ]; then
            echo "Error: $VAR_FILE not found. Copy terraform/environments/example.tfvars.example to $VAR_FILE first." >&2
            exit 1
        fi
        terraform -chdir=terraform plan -var-file="environments/${ENV_NAME}.tfvars"
    else
        terraform -chdir=terraform plan
    fi

# Toggle IAP authorization enforcement mode (enforced | dry-run | status)
governance-enforce mode="status":
    #!/usr/bin/env bash
    set -euo pipefail
    RAW={{ quote(mode) }}
    bash scripts/governance/enforce.sh "${RAW#mode=}"

# Inspect Agent Gateway, IAP Data Access, and telemetry logs
governance-logs arg1="audit" arg2="1h":
    #!/usr/bin/env bash
    set -euo pipefail
    ACTION="audit"
    FRESHNESS="1h"
    for raw in {{ quote(arg1) }} {{ quote(arg2) }}; do
        case "$raw" in
            action=*) ACTION="${raw#action=}" ;;
            freshness=*) FRESHNESS="${raw#freshness=}" ;;
            audit|denied|who|mcp|unregistered|model-armor|armor|model-armor-blocked|armor-blocked)
                ACTION="$raw"
                ;;
            *[smhd]) FRESHNESS="$raw" ;;
            *) ACTION="$raw" ;;
        esac
    done
    bash scripts/governance/verify_logs.sh "$ACTION" --freshness "$FRESHNESS"

# Run live A2A governance smoke tests against the deployed SOC Orchestrator
governance-smoke-test case="":
    #!/usr/bin/env bash
    set -euo pipefail
    RAW={{ quote(case) }}
    CASE_SEL="${RAW#case=}"
    if [ -n "$CASE_SEL" ]; then
        {{ python }} scripts/governance/smoke_test.py --case "$CASE_SEL"
    else
        {{ python }} scripts/governance/smoke_test.py
    fi

# Run every offline governance shell harness (no network, no credentials)
governance-test:
    bash scripts/governance/tests/run_all.sh

# Lint governance shell scripts and check Terraform formatting
governance-lint:
    shellcheck --severity=warning scripts/governance/*.sh scripts/governance/tests/*.sh
    terraform -chdir=terraform fmt -check -recursive

# Run ADK delegation rubric evaluation for the governed SOC Orchestrator (mode: stub | live)
governance-eval mode="stub":
    #!/usr/bin/env bash
    set -euo pipefail
    RAW={{ quote(mode) }}
    GOVERNED_EVAL_MODE="${RAW#mode=}"
    export GOVERNED_EVAL_MODE
    export GOOGLE_GENAI_USE_VERTEXAI="${GOOGLE_GENAI_USE_VERTEXAI:-TRUE}"
    export GOOGLE_CLOUD_LOCATION="${GOOGLE_CLOUD_LOCATION:-global}"
    if [ -z "${GOOGLE_CLOUD_PROJECT:-}" ] && command -v gcloud >/dev/null 2>&1; then
        GOOGLE_CLOUD_PROJECT="$(gcloud config get-value project 2>/dev/null || true)"
        export GOOGLE_CLOUD_PROJECT
    fi
    if [ "$GOVERNED_EVAL_MODE" = "live" ]; then
        export ENABLE_AGENT_REGISTRY_DISCOVERY="${ENABLE_AGENT_REGISTRY_DISCOVERY:-true}"
        export AGENT_REGISTRY_PROJECT_ID="${AGENT_REGISTRY_PROJECT_ID:-${GOOGLE_CLOUD_PROJECT:-}}"
        export AGENT_REGISTRY_LOCATION="${AGENT_REGISTRY_LOCATION:-us-central1}"
    fi
    if ! printf '%s\n' 'import rouge_score' | {{ python }} >/dev/null 2>&1; then
        echo 'Missing ADK evaluation extras (e.g. rouge_score). Install with: pip install "google-adk[eval]==2.13.0"' >&2
        exit 1
    fi
    EVAL_AGENT_DIR="governed_agents/evals/soc_orchestrator_eval"
    EVAL_SET_PATH="governed_agents/evals/soc_orchestrator.evalset.json"
    EVAL_CONFIG_PATH="governed_agents/evals/test_config.json"
    {{ python }} -m google.adk.cli eval \
        "$EVAL_AGENT_DIR" \
        "$EVAL_SET_PATH" \
        --config_file_path="$EVAL_CONFIG_PATH" \
        --print_detailed_results

# Show whether the Gemini Enterprise app is bound to the egress Agent Gateway and whether the governed orchestrator is published (derives GE_* from terraform output unless overridden)
governance-ge-status:
    #!/usr/bin/env bash
    set -euo pipefail
    eval "$(bash scripts/governance/ge_env.sh)"
    bash scripts/governance/bind_ge_app.sh status
    bash scripts/governance/ge_agent.sh status

# Emergency rollback: remove the governed orchestrator from the Gemini Enterprise app, then unbind the gateway (derives GE_* from terraform output unless overridden)
governance-ge-rollback:
    #!/usr/bin/env bash
    set -euo pipefail
    eval "$(bash scripts/governance/ge_env.sh)"
    bash scripts/governance/ge_agent.sh delete
    bash scripts/governance/bind_ge_app.sh unbind

# Launch the 3-tab Gemini Decision 1 interactive demo web app
governance-demos port="8787":
    #!/usr/bin/env bash
    set -euo pipefail
    RAW={{ quote(port) }}
    PORT="${RAW#port=}"
    {{ python }} scripts/governance/demos/simple_demos_app.py --port "$PORT"

# Seed fresh Chronicle SIEM UDM events for the live Gemini Enterprise demos (Demos 1 and 3)
governance-demos-seed:
    {{ python }} scripts/governance/demos/seed_simple_demos_udm.py
