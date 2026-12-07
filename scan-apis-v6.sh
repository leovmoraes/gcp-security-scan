#!/bin/bash
# ==============================================================================
# GCP Security Posture Scanner (API Keys & Service Accounts)
#
# Ferramenta para varredura e auditoria de postura de seguranca no GCP:
# 1. API Keys: restricoes de aplicacao, de APIs e exposicao a servicos de IA Generativa.
# 2. Service Accounts: roles primitivas (Owner/Editor) e chaves JSON de usuario.
# Gera relatorios em CSV e HTML interativo com link direto para o navegador.
# ==============================================================================

set -o pipefail

show_help() {
    cat << EOF
Uso: $(basename "$0") [OPCAO / ALVO]

Opcoes e Alvos:
  <ORG_ID>            ID numerico da Organizacao para varredura completa via Cloud Asset
  <PROJECT_ID>        ID de um projeto GCP unico para varredura individual
  <ARQUIVO>           Caminho para arquivo (.csv, .json, .txt) contendo lista de projetos
  --skip-preflight    Pula a verificacao inicial de APIs e permissoes
  -h, --help          Exibe esta mensagem de ajuda

Sem argumentos:
  Inicia o assistente interativo no terminal.
EOF
}

# Tratamento de argumentos CLI
SKIP_PREFLIGHT=false
INPUT=""

for arg in "$@"; do
    case "$arg" in
        -h|--help)
            show_help
            exit 0
            ;;
        --skip-preflight)
            SKIP_PREFLIGHT=true
            ;;
        *)
            if [ -z "$INPUT" ]; then
                INPUT="$arg"
            fi
            ;;
    esac
done

# ==============================================================================
# PRE-FLIGHT CHECKS & SELF-HEALING
# ==============================================================================

check_preflight_environment() {
    echo "========================================================"
    echo "🔍 GCP SECURITY POSTURE SCANNER - PRE-FLIGHT CHECK"
    echo "========================================================"

    # 1. Dependencias locais
    local MISSING_TOOLS=()
    for tool in gcloud python3; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            MISSING_TOOLS+=("$tool")
        fi
    done
    if [ ${#MISSING_TOOLS[@]} -gt 0 ]; then
        echo "❌ Ferramentas obrigatorias ausentes no ambiente: ${MISSING_TOOLS[*]}"
        echo "Por favor, instale-as antes de executar o script."
        exit 1
    fi

    # 2. Autenticacao e Identidade Ativa
    CURRENT_USER=$(gcloud config get-value account 2>/dev/null)
    EXECUTOR_PROJ=$(gcloud config get-value project 2>/dev/null)

    if [ -z "$CURRENT_USER" ]; then
        echo "❌ Nenhuma conta autenticada no gcloud. Execute 'gcloud auth login' antes de continuar."
        exit 1
    fi
    echo "👤 Usuario Ativo: $CURRENT_USER"

    # Define formato de member para IAM (user vs serviceAccount)
    if [[ "$CURRENT_USER" == *".gserviceaccount.com" ]]; then
        MEMBER_SPEC="serviceAccount:$CURRENT_USER"
    else
        MEMBER_SPEC="user:$CURRENT_USER"
    fi

    # 3. Projeto Executor (Cota SDK)
    if [ -z "$EXECUTOR_PROJ" ]; then
        echo "⚠️ Nenhum projeto ativo configurado no gcloud."
        echo "💡 O Cloud SDK requer um projeto ativo para consumir a cota de telemetria das chamadas de API."
        if [ -t 0 ]; then
            read -r -p "👉 Digite o Project ID do seu projeto executor: " EXECUTOR_PROJ
            if [ -n "$EXECUTOR_PROJ" ]; then
                gcloud config set project "$EXECUTOR_PROJ" --quiet
            fi
        fi
        if [ -z "$EXECUTOR_PROJ" ]; then
            echo "❌ Nenhum projeto executor definido. Abortando."
            exit 1
        fi
    fi
    echo "⚙️ Projeto Executor (Cota SDK): $EXECUTOR_PROJ"

    # 4. APIs Obrigatorias no Projeto Executor
    echo "📡 Verificando APIs habilitadas no projeto executor ($EXECUTOR_PROJ)..."
    local REQUIRED_APIS=(
        "cloudresourcemanager.googleapis.com"
        "serviceusage.googleapis.com"
        "iam.googleapis.com"
        "apikeys.googleapis.com"
        "cloudasset.googleapis.com"
        "cloudbilling.googleapis.com"
    )

    local ENABLED_SERVICES
    ENABLED_SERVICES=$(gcloud services list --enabled --project="$EXECUTOR_PROJ" --format="value(config.name)" --quiet 2>/dev/null)

    local MISSING_APIS=()
    for api in "${REQUIRED_APIS[@]}"; do
        if ! echo "$ENABLED_SERVICES" | grep -qx "$api"; then
            MISSING_APIS+=("$api")
        fi
    done

    if [ ${#MISSING_APIS[@]} -gt 0 ]; then
        echo "⚠️ As seguintes APIs recomendadas estao DESATIVADAS no projeto executor ($EXECUTOR_PROJ):"
        for api in "${MISSING_APIS[@]}"; do
            echo "   - $api"
        done

        local ENABLE_DECISION="n"
        if [ -t 0 ]; then
            read -r -p "❓ Deseja que o script tente habilitar essas APIs agora no projeto $EXECUTOR_PROJ? (s/n): " ENABLE_DECISION
        fi

        if [[ "$ENABLE_DECISION" =~ ^[sSyY]$ ]]; then
            echo "⏳ Habilitando APIs faltantes em $EXECUTOR_PROJ..."
            if gcloud services enable "${MISSING_APIS[@]}" --project="$EXECUTOR_PROJ" --quiet; then
                echo "✅ APIs habilitadas com sucesso!"
            else
                echo "⚠️ Nao foi possivel habilitar automaticamente as APIs."
                echo "💡 Verifique se o seu usuario tem a role 'roles/serviceusage.serviceUsageAdmin'."
            fi
        else
            echo "ℹ️ Continuando sem habilitar. Algumas consultas podem falhar caso a API seja requerida."
        fi
    else
        echo "✅ Todas as APIs recomendadas estao ativas no projeto executor."
    fi

    # 5. Verificacao de Visibilidade de Faturamento (Cloud Billing)
    echo "💳 Verificando visibilidade de Faturamento (Cloud Billing)..."
    local BILLING_ERR
    BILLING_ERR=$(gcloud beta billing projects describe "$EXECUTOR_PROJ" --format="value(billingEnabled)" --quiet 2>&1 >/dev/null)
    local BILLING_STATUS=$?

    if [ $BILLING_STATUS -ne 0 ]; then
        echo "⚠️ AVISO IMPORTANTE SOBRE FATURAMENTO (BILLING):"
        echo "   O scanner filtra e analisa APENAS projetos com faturamento ativo (para ignorar milhares de projetos de Apps Script sem impacto financeiro)."
        echo "   No entanto, a conta '$CURRENT_USER' nao conseguiu consultar o status de faturamento no projeto executor ($EXECUTOR_PROJ)."
        echo "   💡 Permissao recomendada: 'roles/billing.viewer' ou permissao 'resourcemanager.projects.get'."
        echo "   ⚠️ Se a sua conta nao tiver acesso a essas informacoes, projetos com faturamento ativo poderao ser ignorados por falta de visibilidade."

        local CONT_BILLING="s"
        if [ -t 0 ]; then
            read -r -p "❓ Deseja continuar a execucao mesmo assim? (s/n): " CONT_BILLING
            if [[ ! "$CONT_BILLING" =~ ^[sSyY]$ ]]; then
                echo "🛑 Execucao cancelada pelo usuario para ajuste de permissoes."
                exit 0
            fi
        fi
    else
        echo "✅ Acesso a informacoes de faturamento verificado."
    fi

    echo "--------------------------------------------------------"
}

check_target_permissions() {
    local TARGET_TYPE="$1" # "PROJECT" ou "ORG"
    local TARGET_ID="$2"

    [ -z "$TARGET_ID" ] && return
    [ "$SKIP_PREFLIGHT" = true ] && return

    if [ "$TARGET_TYPE" == "PROJECT" ]; then
        echo "🔐 Verificando permissoes no projeto alvo: $TARGET_ID..."
        if ! gcloud projects get-iam-policy "$TARGET_ID" --limit=1 --format="none" --quiet 2>/dev/null; then
            echo "⚠️ O usuario '$CURRENT_USER' nao parece ter permissao de leitura (IAM) no projeto '$TARGET_ID'."
            echo "💡 Role recomendada: roles/iam.securityReviewer ou roles/viewer"

            local GRANT_DECISION="n"
            if [ -t 0 ]; then
                read -r -p "❓ Deseja tentar conceder 'roles/iam.securityReviewer' para '$CURRENT_USER' no projeto '$TARGET_ID'? (s/n): " GRANT_DECISION
            fi

            if [[ "$GRANT_DECISION" =~ ^[sSyY]$ ]]; then
                echo "⏳ Tentando atribuir role 'roles/iam.securityReviewer'..."
                if gcloud projects add-iam-policy-binding "$TARGET_ID" \
                    --member="$MEMBER_SPEC" \
                    --role="roles/iam.securityReviewer" \
                    --condition=None --quiet >/dev/null 2>&1; then
                    echo "✅ Permissao atribuida com sucesso no projeto $TARGET_ID!"
                else
                    echo "⚠️ Falha ao conceder permissao (privilegios insuficientes; requer Owner ou Security Admin)."
                    echo "💡 Solicite ao administrador do projeto executar:"
                    echo "   gcloud projects add-iam-policy-binding $TARGET_ID --member='$MEMBER_SPEC' --role='roles/iam.securityReviewer'"
                fi
            fi
        else
            echo "✅ Permissoes de leitura no projeto $TARGET_ID confirmadas."
        fi

    elif [ "$TARGET_TYPE" == "ORG" ]; then
        echo "🔐 Verificando permissoes na Organizacao alvo: $TARGET_ID..."
        if ! gcloud organizations get-iam-policy "$TARGET_ID" --limit=1 --format="none" --quiet 2>/dev/null; then
            echo "⚠️ O usuario '$CURRENT_USER' nao possui visibilidade direta de IAM na Organizacao '$TARGET_ID'."
            echo "💡 Roles recomendadas na Organizacao: roles/resourcemanager.organizationViewer e roles/cloudasset.viewer"

            local GRANT_ORG_DECISION="n"
            if [ -t 0 ]; then
                read -r -p "❓ Deseja tentar atribuir 'roles/cloudasset.viewer' para '$CURRENT_USER' na Organizacao '$TARGET_ID'? (s/n): " GRANT_ORG_DECISION
            fi

            if [[ "$GRANT_ORG_DECISION" =~ ^[sSyY]$ ]]; then
                echo "⏳ Tentando atribuir role na Organizacao..."
                if gcloud organizations add-iam-policy-binding "$TARGET_ID" \
                    --member="$MEMBER_SPEC" \
                    --role="roles/cloudasset.viewer" \
                    --condition=None --quiet >/dev/null 2>&1; then
                    echo "✅ Permissao atribuida com sucesso na Organizacao $TARGET_ID!"
                else
                    echo "⚠️ Falha ao conceder permissao na Organizacao (requer privilegio de Organization Administrator)."
                    echo "💡 Solicite ao administrador da organizacao executar:"
                    echo "   gcloud organizations add-iam-policy-binding $TARGET_ID --member='$MEMBER_SPEC' --role='roles/cloudasset.viewer'"
                fi
            fi
        else
            echo "✅ Permissoes na Organizacao $TARGET_ID confirmadas."
        fi
    fi
}

# Execucao do Pre-flight inicial se nao ignorado
if [ "$SKIP_PREFLIGHT" = false ]; then
    check_preflight_environment
fi

if [ -z "$INPUT" ]; then
    echo "--------------------------------------------------------"
    echo "🔍 SELECAO DE ESCOPO DA VARREDURA"
    echo "1. ORGANIZACAO: Digite o ID (apenas numeros)"
    echo "2. PROJETO UNICO: Digite o Project ID"
    echo "3. LISTA: Digite o caminho do arquivo (.csv, .json, .txt)"
    echo "4. TUDO (GLOBAL): Pressione [ENTER]"
    echo "--------------------------------------------------------"
    read -r -p "Escolha uma opcao: " INPUT
fi

DATA_ATUAL=$(date +%Y-%m-%d_%H-%M)
TEMP_REPORT="final_scan_tmp.csv"
WARNED_BILLING_PERM=false
echo "ORGANIZATION,ORG_ID,PROJECT_ID,TIPO_RECURSO,NIVEL_RISCO,MOTIVO,RECURSO" > "$TEMP_REPORT"

scan_project() {
    local RAW_PID="$1"
    local ORG_NAME="${2:-N/A}"
    local ORG_NUM="$3"

    # Limpeza de caracteres especiais, aspas, espacos e quebras de linha
    RAW_PID=$(echo "$RAW_PID" | tr -d '"' | tr -d ' ' | tr -d '\r')
    
    # Se o ID for vazio ou contiver colchetes (ex: [Charges...]), ignora
    if [ -z "$RAW_PID" ] || [[ "$RAW_PID" == *"["* ]]; then
        return
    fi

    PID=$(gcloud projects describe "$RAW_PID" --format="value(projectId)" --quiet 2>/dev/null)
    [ -z "$PID" ] && PID="$RAW_PID"
    [[ $PID == sys-* ]] && return

    if [ "$ORG_NAME" == "N/A" ] || [ -z "$ORG_NUM" ]; then
        ORG_INFO=$(gcloud projects get-ancestors "$PID" --format="value(id,type)" --quiet 2>/dev/null | grep "organization" | head -n 1)
        ORG_NUM=$(echo "$ORG_INFO" | awk '{print $1}')
        [ -n "$ORG_NUM" ] && ORG_NAME=$(gcloud organizations describe "$ORG_NUM" --format="value(displayName)" --quiet 2>/dev/null || echo "N/A")
    fi

    BILLING_OUT=$(gcloud beta billing projects describe "$PID" --format="value(billingEnabled)" --quiet 2>&1)
    BILLING_RC=$?
    if [ $BILLING_RC -ne 0 ]; then
        if [ "$WARNED_BILLING_PERM" != true ]; then
            if echo "$BILLING_OUT" | grep -qi "permission"; then
                echo "    ⚠️ [AVISO] Sem permissao para consultar faturamento em '$PID'. Projeto ignorado pelo filtro de billing."
                echo "    💡 Atribua 'roles/billing.viewer' ou permissao no projeto para auditar projetos com faturamento."
                WARNED_BILLING_PERM=true
            fi
        fi
        return
    fi
    [ "$BILLING_OUT" != "True" ] && return

    # --- 1. SCAN DE API KEYS ---
    export AI_ENABLED_LIST=$(gcloud services list --enabled --project="$PID" \
        --filter="name:generativelanguage.googleapis.com OR name:aiplatform.googleapis.com OR name:cloudaicomputing.googleapis.com" \
        --format="value(config.name)" --quiet 2>/dev/null | tr '\n' ' ')

    KEYS_DATA=$(gcloud services api-keys list --project="$PID" --format="json" --quiet 2>/dev/null)
    
    API_RESULTS=""
    if [ -n "$KEYS_DATA" ] && [ "$KEYS_DATA" != "[]" ]; then
        API_RESULTS=$(echo "$KEYS_DATA" | python3 -c "
import json, sys, os
try:
    keys = json.load(sys.stdin)
    ai_list = os.environ.get('AI_ENABLED_LIST', '')
    ai_active = len(ai_list.strip()) > 0
    for k in keys:
        if k.get('deleteTime'): continue
        restr = k.get('restrictions', {})
        has_app = any(x in restr for x in ['browserKeyRestrictions', 'serverKeyRestrictions', 'androidKeyRestrictions', 'iosKeyRestrictions'])
        targets = restr.get('apiTargets', [])
        is_unr = len(targets) == 0
        allows_ai = is_unr or any(any(w in t.get('service', '').lower() for w in ['ai', 'generative', 'language']) for t in targets)
        risco = '4-BAIXO'; motivo = 'Restrita App + APIs Limitadas (<10)'
        if not has_app:
            if ai_active and allows_ai:
                risco = '1-CRITICO'; motivo = 'Irrestrita App + IA Ativa e Permitida'
            else:
                risco = '2-ALTO'; motivo = f'Irrestrita App + {len(targets) if targets else \"Todas\"} APIs (Sem IA)'
        elif is_unr or len(targets) > 10:
            risco = '3-MEDIO'; motivo = 'Restrita App + Muitas APIs ou Sem restricao de servico'
        print(f'{risco}|{motivo}|{k.get(\"displayName\", \"Sem Nome\")}')
except Exception:
    pass
")
    fi

    # --- 2. SCAN DE SERVICE ACCOUNTS ---
    SA_RESULTS=$(python3 - "$PID" << 'EOF'
import sys, subprocess, json

pid = sys.argv[1]
primitive_roles = {'roles/owner', 'roles/editor'}

iam_out = subprocess.run(['gcloud', 'projects', 'get-iam-policy', pid, '--format=json', '--quiet'], capture_output=True, text=True)
iam_policy = json.loads(iam_out.stdout) if iam_out.returncode == 0 else {}

sa_roles = {}
for b in iam_policy.get('bindings', []):
    role = b.get('role', '')
    for m in b.get('members', []):
        if m.startswith('serviceAccount:'):
            sa_email = m.split('serviceAccount:')[1]
            sa_roles.setdefault(sa_email, set()).add(role)

sa_out = subprocess.run(['gcloud', 'iam', 'service-accounts', 'list', f'--project={pid}', '--format=json', '--quiet'], capture_output=True, text=True)
local_sas = json.loads(sa_out.stdout) if sa_out.returncode == 0 else []

sa_findings = []

for sa in local_sas:
    # Desconsidera Service Accounts com status Disabled (Desativadas)
    if sa.get('disabled', False):
        continue

    email = sa.get('email')
    roles = sa_roles.get(email, set())
    has_primitive = any(r in primitive_roles for r in roles)
    
    keys_out = subprocess.run(['gcloud', 'iam', 'service-accounts', 'keys', 'list', f'--iam-account={email}', '--managed-by=user', f'--project={pid}', '--format=json', '--quiet'], capture_output=True, text=True)
    user_keys = json.loads(keys_out.stdout) if keys_out.returncode == 0 else []
    key_count = len(user_keys)
    
    prim_str = ', '.join(sorted(roles & primitive_roles))
    if has_primitive and key_count > 0:
        risco = '1-CRITICO'
        motivo = f'Role Primitiva ({prim_str}) + {key_count} Chave(s) JSON'
        sa_findings.append((risco, motivo, email))
    elif has_primitive and key_count == 0:
        risco = '2-ALTO'
        motivo = f'Role Primitiva ({prim_str}) sem Chave JSON'
        sa_findings.append((risco, motivo, email))
    elif key_count > 0:
        risco = '3-MEDIO'
        motivo = f'Roles Especificas + {key_count} Chave(s) JSON'
        sa_findings.append((risco, motivo, email))

for email, roles in sa_roles.items():
    if not any(s.get('email') == email for s in local_sas):
        # Desconsidera Service Agents internos gerenciados pelo Google (Google APIs, Cloud Build, etc.)
        if (email.endswith('@cloudservices.gserviceaccount.com') or
            email.endswith('@cloudbuild.gserviceaccount.com') or
            (email.startswith('service-') and '.iam.gserviceaccount.com' in email)):
            continue

        # Verifica se a Service Account externa esta desativada
        sa_desc = subprocess.run(['gcloud', 'iam', 'service-accounts', 'describe', email, '--format=json', '--quiet'], capture_output=True, text=True)
        if sa_desc.returncode == 0:
            try:
                sa_data = json.loads(sa_desc.stdout)
                if sa_data.get('disabled', False):
                    continue
            except Exception:
                pass

        if any(r in primitive_roles for r in roles):
            prim_str = ', '.join(sorted(roles & primitive_roles))
            risco = '2-ALTO'
            motivo = f'Role Primitiva ({prim_str}) [Conta Externa]'
            sa_findings.append((risco, motivo, email))

for f in sa_findings:
    print(f'{f[0]}|{f[1]}|{f[2]}')
EOF
)

    # --- 3. REGISTRO DOS ACHADOS ---
    if [ -n "$API_RESULTS" ] || [ -n "$SA_RESULTS" ]; then
        echo "📂 Projeto: $PID"
        if [ -n "$API_RESULTS" ]; then
            echo "$API_RESULTS" | while IFS="|" read -r RISCO MOTIVO KNAME; do
                [ -z "$RISCO" ] && continue
                echo "    🔑 [API KEY] $KNAME -> $RISCO"
                echo "$ORG_NAME,$ORG_NUM,$PID,API_KEY,$RISCO,\"$MOTIVO\",\"$KNAME\"" >> "$TEMP_REPORT"
            done
        fi
        if [ -n "$SA_RESULTS" ]; then
            echo "$SA_RESULTS" | while IFS="|" read -r RISCO MOTIVO SA_EMAIL; do
                [ -z "$RISCO" ] && continue
                echo "    🤖 [SERVICE ACCOUNT] $SA_EMAIL -> $RISCO"
                echo "$ORG_NAME,$ORG_NUM,$PID,SERVICE_ACCOUNT,$RISCO,\"$MOTIVO\",\"$SA_EMAIL\"" >> "$TEMP_REPORT"
            done
        fi
    fi
}

# --- LOGICA DE DIRECIONAMENTO ---

if [ -z "$INPUT" ]; then
    echo "🌐 Iniciando Varredura Global..."
    FINAL_NAME="relatorio_global_${DATA_ATUAL}.csv"
    HTML_NAME="relatorio_global_${DATA_ATUAL}.html"
    gcloud organizations list --format="value(displayName,name)" --quiet 2>/dev/null | sed 's|organizations/||' > orgs_tmp.txt
    while read -r ONAME OID; do
        [ -z "$OID" ] && continue
        echo "🏢 Org: $ONAME ($OID)"
        
        PROJECT_LIST=$(gcloud asset search-all-resources --scope="organizations/$OID" --asset-types="apikeys.googleapis.com/Key,iam.googleapis.com/ServiceAccountKey" --format="value(project)" --quiet 2>/dev/null | sed 's|projects/||' | sort -u)
        if [ -z "$PROJECT_LIST" ]; then
            PROJECT_LIST=$(gcloud projects list --filter="parent.id=$OID" --format="value(projectId)" --quiet 2>/dev/null)
        fi

        for p in $PROJECT_LIST; do
            scan_project "$p" "$ONAME" "$OID"
        done
    done < orgs_tmp.txt
    rm -f orgs_tmp.txt

elif [ -f "$INPUT" ]; then
    echo "📄 Arquivo detectado ($INPUT). Analisando lista..."
    FINAL_NAME="relatorio_lista_${DATA_ATUAL}.csv"
    HTML_NAME="relatorio_lista_${DATA_ATUAL}.html"
    
    if [[ "$INPUT" == *.json ]]; then
        PROJECT_LIST=$(python3 -c "import json, sys; data=json.load(open(sys.argv[1])); print('\n'.join(data) if isinstance(data, list) else '')" "$INPUT")
    else
        # Pula cabecalho, pega 2a coluna (Project ID), remove linhas com [ e linhas vazias
        PROJECT_LIST=$(tail -n +2 "$INPUT" | cut -d',' -f2 | grep -v "\[" | sed '/^$/d')
    fi

    for p in $PROJECT_LIST; do
        scan_project "$p"
    done

elif [[ "$INPUT" =~ ^[0-9]+$ ]]; then
    check_target_permissions "ORG" "$INPUT"
    ORG_NAME=$(gcloud organizations describe "$INPUT" --format="value(displayName)" --quiet 2>/dev/null || echo "Org-$INPUT")
    FINAL_NAME="relatorio_org_${INPUT}_${DATA_ATUAL}.csv"
    HTML_NAME="relatorio_org_${INPUT}_${DATA_ATUAL}.html"
    echo "🏢 Iniciando Varredura na Org: $ORG_NAME ($INPUT)..."
    
    PROJECT_LIST=$(gcloud asset search-all-resources --scope="organizations/$INPUT" --asset-types="apikeys.googleapis.com/Key,iam.googleapis.com/ServiceAccountKey" --format="value(project)" --quiet 2>/dev/null | sed 's|projects/||' | sort -u)
    if [ -z "$PROJECT_LIST" ]; then
        PROJECT_LIST=$(gcloud projects list --filter="parent.id=$INPUT" --format="value(projectId)" --quiet 2>/dev/null)
    fi

    for p in $PROJECT_LIST; do
        scan_project "$p" "$ORG_NAME" "$INPUT"
    done

else
    check_target_permissions "PROJECT" "$INPUT"
    FINAL_NAME="relatorio_projeto_${INPUT}_${DATA_ATUAL}.csv"
    HTML_NAME="relatorio_projeto_${INPUT}_${DATA_ATUAL}.html"
    echo "🔍 Analisando projeto unico: $INPUT..."
    scan_project "$INPUT" "N/A" ""
fi

# --- FINALIZACAO ---
echo "--------------------------------------------------------"
if [ -f "$TEMP_REPORT" ] && [ $(wc -l < "$TEMP_REPORT") -gt 1 ]; then
    COUNT=$(($(wc -l < "$TEMP_REPORT") - 1))
    echo "🎯 Scan Finalizado! Achados: $COUNT"
    
    if [ -t 0 ]; then
        read -r -p "❓ Deseja salvar os relatorios (CSV e HTML)? (s/n): " DECISION
    else
        DECISION="s"
    fi

    if [[ "$DECISION" =~ ^[sSyY]$ ]]; then
        mv "$TEMP_REPORT" "$FINAL_NAME"
        echo "📂 Relatorio CSV salvo: $FINAL_NAME"
        
        # Geracao do Relatorio HTML Standalone
        python3 - "$FINAL_NAME" "$HTML_NAME" << 'EOF'
import sys, csv, json, os
from datetime import datetime

csv_path = sys.argv[1]
html_path = sys.argv[2]

rows = []
with open(csv_path, 'r', encoding='utf-8') as f:
    for r in csv.DictReader(f):
        rows.append(r)

count_total = len(rows)
count_critico = sum(1 for r in rows if 'CRIT' in r.get('NIVEL_RISCO', '').upper())
count_alto = sum(1 for r in rows if 'ALTO' in r.get('NIVEL_RISCO', '').upper())
count_medio = sum(1 for r in rows if 'MED' in r.get('NIVEL_RISCO', '').upper())
count_baixo = sum(1 for r in rows if 'BAIX' in r.get('NIVEL_RISCO', '').upper())

now_str = datetime.now().strftime('%d/%m/%Y %H:%M')
rows_json = json.dumps(rows)

html_code = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>GCP Security Posture Report</title>
    <style>
        :root {{
            --bg: #0b0f19;
            --surface: #151d2f;
            --surface-hover: #1e293b;
            --border: #243048;
            --text-main: #f1f5f9;
            --text-muted: #94a3b8;
            --primary: #38bdf8;
            --danger: #ef4444;
            --danger-bg: rgba(239, 68, 68, 0.15);
            --warning: #f97316;
            --warning-bg: rgba(249, 115, 22, 0.15);
            --caution: #eab308;
            --caution-bg: rgba(234, 179, 8, 0.15);
            --safe: #22c55e;
            --safe-bg: rgba(34, 197, 94, 0.15);
            --badge-api: #0284c7;
            --badge-sa: #8b5cf6;
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background-color: var(--bg);
            color: var(--text-main);
            padding: 30px 20px;
            line-height: 1.5;
        }}
        .container {{
            max-width: 1350px;
            margin: 0 auto;
        }}
        header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 15px;
            margin-bottom: 25px;
            padding-bottom: 20px;
            border-bottom: 1px solid var(--border);
        }}
        .title-area h1 {{
            font-size: 1.7rem;
            font-weight: 700;
            display: flex;
            align-items: center;
            gap: 10px;
            color: #fff;
        }}
        .title-area p {{
            color: var(--text-muted);
            font-size: 0.95rem;
            margin-top: 6px;
        }}
        .badge-date {{
            background: var(--surface);
            border: 1px solid var(--border);
            padding: 8px 16px;
            border-radius: 20px;
            font-size: 0.85rem;
            color: var(--text-muted);
        }}
        .badge-date strong {{
            color: var(--primary);
        }}
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-bottom: 25px;
        }}
        .card {{
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 18px 20px;
            display: flex;
            flex-direction: column;
            gap: 6px;
            transition: transform 0.15s ease;
        }}
        .card:hover {{
            transform: translateY(-2px);
        }}
        .card-label {{
            font-size: 0.8rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            color: var(--text-muted);
        }}
        .card-value {{
            font-size: 2rem;
            font-weight: 700;
            color: #fff;
        }}
        .card.critico {{ border-left: 4px solid var(--danger); }}
        .card.alto {{ border-left: 4px solid var(--warning); }}
        .card.medio {{ border-left: 4px solid var(--caution); }}
        .card.baixo {{ border-left: 4px solid var(--safe); }}
        
        .controls {{
            display: flex;
            gap: 12px;
            flex-wrap: wrap;
            margin-bottom: 20px;
            background: var(--surface);
            padding: 15px;
            border-radius: 10px;
            border: 1px solid var(--border);
        }}
        .search-box {{
            flex: 1;
            min-width: 260px;
        }}
        .search-box input, .filter-select select {{
            width: 100%;
            padding: 10px 14px;
            background: #0b0f19;
            border: 1px solid var(--border);
            border-radius: 8px;
            color: #fff;
            font-size: 0.9rem;
            outline: none;
        }}
        .search-box input:focus, .filter-select select:focus {{
            border-color: var(--primary);
        }}
        .filter-select select {{
            cursor: pointer;
        }}
        .table-container {{
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 12px;
            overflow-x: auto;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.2);
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            text-align: left;
            font-size: 0.9rem;
        }}
        thead {{
            background: #111827;
            border-bottom: 1px solid var(--border);
        }}
        th {{
            padding: 14px 16px;
            font-weight: 600;
            color: var(--text-muted);
            text-transform: uppercase;
            font-size: 0.75rem;
            letter-spacing: 0.5px;
        }}
        td {{
            padding: 14px 16px;
            border-bottom: 1px solid var(--border);
            color: var(--text-main);
            vertical-align: middle;
        }}
        tr:last-child td {{ border-bottom: none; }}
        tr:hover td {{
            background: rgba(255, 255, 255, 0.02);
        }}
        .badge {{
            display: inline-flex;
            align-items: center;
            gap: 5px;
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 0.75rem;
            font-weight: 600;
            white-space: nowrap;
        }}
        .badge-critico {{ background: var(--danger-bg); color: #fca5a5; border: 1px solid var(--danger); }}
        .badge-alto {{ background: var(--warning-bg); color: #fdba74; border: 1px solid var(--warning); }}
        .badge-medio {{ background: var(--caution-bg); color: #fde047; border: 1px solid var(--caution); }}
        .badge-baixo {{ background: var(--safe-bg); color: #86efac; border: 1px solid var(--safe); }}
        
        .badge-type-api {{ background: rgba(2, 132, 199, 0.15); color: #7dd3fc; border: 1px solid var(--badge-api); }}
        .badge-type-sa {{ background: rgba(139, 92, 246, 0.15); color: #c4b5fd; border: 1px solid var(--badge-sa); }}
        
        .resource-cell {{
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
            font-size: 0.85rem;
            word-break: break-all;
        }}
        .empty-state {{
            padding: 40px;
            text-align: center;
            color: var(--text-muted);
        }}
        footer {{
            margin-top: 25px;
            text-align: center;
            font-size: 0.8rem;
            color: var(--text-muted);
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div class="title-area">
                <h1>🛡️ GCP Security Posture Report</h1>
                <p>Auditoria de credenciais e postura de seguranca no Google Cloud Platform</p>
            </div>
            <div class="badge-date">
                Gerado em: <strong>{now_str}</strong>
            </div>
        </header>

        <section class="stats-grid">
            <div class="card">
                <span class="card-label">Total de Achados</span>
                <span class="card-value" id="stat-total">{count_total}</span>
            </div>
            <div class="card critico">
                <span class="card-label">1-Crítico</span>
                <span class="card-value" id="stat-critico">{count_critico}</span>
            </div>
            <div class="card alto">
                <span class="card-label">2-Alto</span>
                <span class="card-value" id="stat-alto">{count_alto}</span>
            </div>
            <div class="card medio">
                <span class="card-label">3-Médio</span>
                <span class="card-value" id="stat-medio">{count_medio}</span>
            </div>
            <div class="card baixo">
                <span class="card-label">4-Baixo</span>
                <span class="card-value" id="stat-baixo">{count_baixo}</span>
            </div>
        </section>

        <section class="controls">
            <div class="search-box">
                <input type="text" id="search-input" placeholder="🔎 Filtrar por projeto, recurso, motivo..." onkeyup="filterTable()">
            </div>
            <div class="filter-select">
                <select id="filter-type" onchange="filterTable()">
                    <option value="ALL">Todos os Tipos</option>
                    <option value="API_KEY">🔑 API Keys</option>
                    <option value="SERVICE_ACCOUNT">🤖 Service Accounts</option>
                </select>
            </div>
            <div class="filter-select">
                <select id="filter-risk" onchange="filterTable()">
                    <option value="ALL">Todos os Riscos</option>
                    <option value="CRITICO">1-Crítico</option>
                    <option value="ALTO">2-Alto</option>
                    <option value="MEDIO">3-Médio</option>
                    <option value="BAIXO">4-Baixo</option>
                </select>
            </div>
        </section>

        <section class="table-container">
            <table id="report-table">
                <thead>
                    <tr>
                        <th>Organização</th>
                        <th>Project ID</th>
                        <th>Tipo</th>
                        <th>Nível de Risco</th>
                        <th>Motivo / Diagnóstico</th>
                        <th>Recurso Identificado</th>
                    </tr>
                </thead>
                <tbody id="table-body">
                </tbody>
            </table>
            <div id="empty-msg" class="empty-state" style="display:none;">
                Nenhum resultado corresponde aos filtros selecionados.
            </div>
        </section>

        <footer>
            GCP Security Posture Scanner &bull; Relatorio gerado localmente em memoria &bull; Uso Restrito
        </footer>
    </div>

    <script>
        const data = {rows_json};

        function getRiskBadge(risk) {{
            const r = (risk || '').toUpperCase();
            if (r.includes('CRIT')) return '<span class="badge badge-critico">🔴 ' + (risk || '1-CRÍTICO') + '</span>';
            if (r.includes('ALTO')) return '<span class="badge badge-alto">🟠 ' + (risk || '2-ALTO') + '</span>';
            if (r.includes('MED')) return '<span class="badge badge-medio">🟡 ' + (risk || '3-MÉDIO') + '</span>';
            return '<span class="badge badge-baixo">🟢 ' + (risk || '4-BAIXO') + '</span>';
        }}

        function getTypeBadge(type) {{
            const t = (type || '').toUpperCase();
            if (t === 'API_KEY') return '<span class="badge badge-type-api">🔑 API Key</span>';
            if (t === 'SERVICE_ACCOUNT') return '<span class="badge badge-type-sa">🤖 Service Account</span>';
            return '<span class="badge">' + type + '</span>';
        }}

        function escapeHtml(text) {{
            const div = document.createElement('div');
            div.textContent = text || '';
            return div.innerHTML;
        }}

        function renderRows(items) {{
            const tbody = document.getElementById('table-body');
            tbody.innerHTML = '';
            if (items.length === 0) {{
                document.getElementById('empty-msg').style.display = 'block';
                return;
            }}
            document.getElementById('empty-msg').style.display = 'none';

            items.forEach(r => {{
                const tr = document.createElement('tr');
                tr.innerHTML = `
                    <td><strong>${{escapeHtml(r.ORGANIZATION)}}</strong></td>
                    <td><code>${{escapeHtml(r.PROJECT_ID)}}</code></td>
                    <td>${{getTypeBadge(r.TIPO_RECURSO)}}</td>
                    <td>${{getRiskBadge(r.NIVEL_RISCO)}}</td>
                    <td>${{escapeHtml(r.MOTIVO)}}</td>
                    <td class="resource-cell">${{escapeHtml(r.RECURSO)}}</td>
                `;
                tbody.appendChild(tr);
            }});
        }}

        function filterTable() {{
            const q = document.getElementById('search-input').value.toLowerCase();
            const fType = document.getElementById('filter-type').value;
            const fRisk = document.getElementById('filter-risk').value;

            const filtered = data.filter(r => {{
                const matchQuery = !q || Object.values(r).some(v => String(v).toLowerCase().includes(q));
                const matchType = fType === 'ALL' || (r.TIPO_RECURSO || '').toUpperCase() === fType;
                
                let matchRisk = true;
                if (fRisk !== 'ALL') {{
                    const riskStr = (r.NIVEL_RISCO || '').toUpperCase();
                    matchRisk = riskStr.includes(fRisk);
                }}

                return matchQuery && matchType && matchRisk;
            }});

            renderRows(filtered);
        }}

        // Inicializar tabela
        renderRows(data);
    </script>
</body>
</html>
"""

with open(html_path, 'w', encoding='utf-8') as f:
    f.write(html_code)
EOF
        
        FULL_HTML_PATH="$(pwd)/$HTML_NAME"
        echo "🌐 Relatorio HTML salvo: $HTML_NAME"
        echo "🔗 Acesse via browser: file://$FULL_HTML_PATH"
        
        # Opcional: tentar abrir no navegador padrao se interativo
        if [ -t 0 ]; then
            command -v xdg-open >/dev/null 2>&1 && xdg-open "$FULL_HTML_PATH" >/dev/null 2>&1 || \
            command -v open >/dev/null 2>&1 && open "$FULL_HTML_PATH" >/dev/null 2>&1 || true
        fi
    else
        rm -f "$TEMP_REPORT"
        echo "🗑️ Relatorio descartado."
    fi
else
    echo "✅ Concluido. Nenhuma chave ou conta de servico de risco encontrada."
    [ -f "$TEMP_REPORT" ] && rm -f "$TEMP_REPORT"
fi
