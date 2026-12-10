#!/usr/bin/env bash
# Securely capture KOIOS_API_TOKEN without echo into restricted local custody
# OUTSIDE the repository and evidence directories, and verify Preprod auth.
set -euo pipefail

CUSTODY_DIR="${DEVEX_CUSTODY_DIR:-$HOME/.devex-run006-custody}"
TOKEN_FILE="$CUSTODY_DIR/koios.env"

mkdir -p "$CUSTODY_DIR"
chmod 700 "$CUSTODY_DIR"

read -rsp "Introduce tu KOIOS_API_TOKEN (entrada oculta, sin eco): " KOIOS_TOKEN
echo ""

if [ -z "$KOIOS_TOKEN" ]; then
  echo "ERROR: token vacío." >&2
  exit 1
fi

umask 077
printf 'KOIOS_API_TOKEN=%s\n' "$KOIOS_TOKEN" > "$TOKEN_FILE"
chmod 600 "$TOKEN_FILE"

echo "Verificando autenticación contra https://preprod.koios.rest/api/v1/tip ..."
HTTP_VALID=$(curl -s -o /dev/null -w "%{http_code}" \
  -H "Authorization: Bearer $KOIOS_TOKEN" \
  "https://preprod.koios.rest/api/v1/tip")
HTTP_INVALID=$(curl -s -o /dev/null -w "%{http_code}" \
  -H "Authorization: Bearer invalid_token_probe" \
  "https://preprod.koios.rest/api/v1/tip")

unset KOIOS_TOKEN

echo "HTTP valid token   : $HTTP_VALID (esperado: 200)"
echo "HTTP invalid token : $HTTP_INVALID (esperado: 403)"
echo "Guardado con permisos 600 en: $TOKEN_FILE"

if [ "$HTTP_VALID" != "200" ]; then
  echo "ERROR: Koios rechazó el token provisto (HTTP $HTTP_VALID)." >&2
  exit 1
fi
echo "OK: Koios Preprod autenticado correctamente."
