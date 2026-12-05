#!/usr/bin/env bash
# Deploy (or tear down) the PQC Check API as an AWS Lambda function with a Function URL,
# using only the AWS CLI. Safe to re-run: it creates what is missing and updates the rest.
#
#   ./deploy-lambda.sh [deploy]    build, then create/update role, function and URL
#   ./deploy-lambda.sh destroy     delete the URL, function and role
#
# Configuration (environment variables, all optional):
#   FUNCTION_NAME  Lambda function name              (default pqc-check-api)
#   ROLE_NAME      IAM execution role name           (default $FUNCTION_NAME-role)
#   AWS_REGION     region                            (default: from your AWS CLI config)
#   AWS_PROFILE    CLI profile                       (standard AWS CLI variable)
#   ARCH           x86_64 | arm64                    (default x86_64)
#   MEMORY         MB                                (default 256)
#   TIMEOUT        seconds                           (default 60)
#   AUTH_TYPE      NONE (public) | AWS_IAM           (default NONE)
#   CORS_ORIGIN    allowed origin for browsers, or "" to disable CORS (default *)
#   ALLOW_PRIVATE  1 to allow probing private addresses (default unset: blocked)
#   SKIP_BUILD     1 to reuse an existing dist/ zip
set -euo pipefail
cd "$(dirname "$0")"

FUNCTION_NAME=${FUNCTION_NAME:-pqc-check-api}
ROLE_NAME=${ROLE_NAME:-$FUNCTION_NAME-role}
ARCH=${ARCH:-x86_64}
MEMORY=${MEMORY:-256}
TIMEOUT=${TIMEOUT:-60}
AUTH_TYPE=${AUTH_TYPE:-NONE}
CORS_ORIGIN=${CORS_ORIGIN-*}
ZIP=dist/pqc-check-api-lambda.zip

command -v aws >/dev/null || { echo "error: aws CLI not found" >&2; exit 1; }
[ -z "${AWS_REGION:-}" ] || export AWS_DEFAULT_REGION=$AWS_REGION
case "$AUTH_TYPE" in NONE|AWS_IAM) ;; *) echo "error: AUTH_TYPE must be NONE or AWS_IAM" >&2; exit 1 ;; esac
case "$ARCH" in x86_64|arm64) ;; *) echo "error: ARCH must be x86_64 or arm64" >&2; exit 1 ;; esac

log() { echo "==> $*" >&2; }
exists() { "$@" >/dev/null 2>&1; }

cors_json() {
  if [ -n "$CORS_ORIGIN" ]; then
    printf '{"AllowOrigins":["%s"],"AllowMethods":["GET"]}' "$CORS_ORIGIN"
  else
    printf '{}'
  fi
}

env_json() {
  printf '{"Variables":{"ALLOW_PRIVATE":"%s"}}' "${ALLOW_PRIVATE:-0}"
}

ensure_role() {
  if exists aws iam get-role --role-name "$ROLE_NAME"; then
    log "role $ROLE_NAME exists"
  else
    log "creating role $ROLE_NAME"
    aws iam create-role --role-name "$ROLE_NAME" \
      --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}' \
      >/dev/null
    aws iam attach-role-policy --role-name "$ROLE_NAME" \
      --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
    log "waiting for IAM propagation"
    sleep 10
  fi
  ROLE_ARN=$(aws iam get-role --role-name "$ROLE_NAME" --query Role.Arn --output text)
}

ensure_function() {
  if exists aws lambda get-function --function-name "$FUNCTION_NAME"; then
    log "updating code for $FUNCTION_NAME"
    aws lambda update-function-code --function-name "$FUNCTION_NAME" \
      --zip-file "fileb://$ZIP" --architectures "$ARCH" >/dev/null
    aws lambda wait function-updated --function-name "$FUNCTION_NAME"
    log "updating configuration"
    aws lambda update-function-configuration --function-name "$FUNCTION_NAME" \
      --role "$ROLE_ARN" --memory-size "$MEMORY" --timeout "$TIMEOUT" \
      --environment "$(env_json)" >/dev/null
  else
    log "creating function $FUNCTION_NAME"
    # A freshly created role can still be "not assumable" for a few seconds; retry.
    local n
    for n in 1 2 3 4 5 6; do
      if aws lambda create-function --function-name "$FUNCTION_NAME" \
        --runtime provided.al2023 --handler bootstrap --architectures "$ARCH" \
        --role "$ROLE_ARN" --memory-size "$MEMORY" --timeout "$TIMEOUT" \
        --environment "$(env_json)" --zip-file "fileb://$ZIP" >/dev/null; then
        break
      fi
      [ "$n" -lt 6 ] || { echo "error: create-function failed" >&2; exit 1; }
      log "retrying in 10s"; sleep 10
    done
  fi
  aws lambda wait function-active-v2 --function-name "$FUNCTION_NAME"
  aws lambda wait function-updated-v2 --function-name "$FUNCTION_NAME"
}

add_permission() { # sid, then extra args; ignore "already exists"
  local sid=$1; shift
  aws lambda add-permission --function-name "$FUNCTION_NAME" --statement-id "$sid" \
    --principal '*' "$@" >/dev/null 2>&1 || true
}

ensure_url() {
  local cors; cors=$(cors_json)
  if exists aws lambda get-function-url-config --function-name "$FUNCTION_NAME"; then
    log "updating function URL"
    aws lambda update-function-url-config --function-name "$FUNCTION_NAME" \
      --auth-type "$AUTH_TYPE" --cors "$cors" >/dev/null
  else
    log "creating function URL"
    aws lambda create-function-url-config --function-name "$FUNCTION_NAME" \
      --auth-type "$AUTH_TYPE" --cors "$cors" >/dev/null
  fi
  if [ "$AUTH_TYPE" = NONE ]; then
    # Public access needs both permissions on current Lambda.
    add_permission FunctionURLAllowPublicAccess --action lambda:InvokeFunctionUrl \
      --function-url-auth-type NONE
    add_permission FunctionURLAllowInvokeAction --action lambda:InvokeFunction \
      --invoked-via-function-url
  else
    aws lambda remove-permission --function-name "$FUNCTION_NAME" \
      --statement-id FunctionURLAllowPublicAccess >/dev/null 2>&1 || true
    aws lambda remove-permission --function-name "$FUNCTION_NAME" \
      --statement-id FunctionURLAllowInvokeAction >/dev/null 2>&1 || true
  fi
  URL=$(aws lambda get-function-url-config --function-name "$FUNCTION_NAME" \
    --query FunctionUrl --output text)
}

deploy() {
  if [ "${SKIP_BUILD:-0}" != 1 ]; then
    log "building"
    ./package-lambda.sh "$ARCH" >&2
  fi
  [ -f "$ZIP" ] || { echo "error: $ZIP not found" >&2; exit 1; }
  ensure_role
  ensure_function
  ensure_url
  echo
  echo "Deployed $FUNCTION_NAME ($ARCH, auth: $AUTH_TYPE)"
  echo "URL: ${URL}check?domain=example.com"
}

destroy() {
  log "deleting function URL and function"
  aws lambda delete-function-url-config --function-name "$FUNCTION_NAME" 2>/dev/null || true
  aws lambda delete-function --function-name "$FUNCTION_NAME" 2>/dev/null || true
  log "deleting role $ROLE_NAME"
  aws iam detach-role-policy --role-name "$ROLE_NAME" \
    --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole 2>/dev/null || true
  aws iam delete-role --role-name "$ROLE_NAME" 2>/dev/null || true
  echo "Removed $FUNCTION_NAME and $ROLE_NAME (CloudWatch log group /aws/lambda/$FUNCTION_NAME is kept)."
}

case "${1:-deploy}" in
  deploy) deploy ;;
  destroy) destroy ;;
  *) echo "usage: $0 [deploy|destroy]" >&2; exit 1 ;;
esac
