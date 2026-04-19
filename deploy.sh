#!/bin/bash
#===============================================================================
# SSH Monitor — ECS Deployment Script
# Usage: ./deploy.sh <ECR_REGISTRY> <AWS_REGION>
# Example: ./deploy.sh 123456789.dkr.ecr.us-east-1.amazonaws.com us-east-1
#===============================================================================
set -euo pipefail

RED='\033[0;31m'; GRN='\033[0;32m'; YEL='\033[0;33m'; BLU='\033[0;34m'
NC='\033[0m'
info()  { echo -e "${BLU}[INFO]${NC}  $*"; }
ok()    { echo -e "${GRN}[ OK ]${NC}  $*"; }
warn()  { echo -e "${YEL}[WARN]${NC}  $*"; }
err()   { echo -e "${RED}[ERR ]${NC}  $*" >&2; }

ECR_REGISTRY="${1:-}"
AWS_REGION="${2:-${AWS_REGION:-us-east-1}}"

if [ -z "$ECR_REGISTRY" ]; then
    echo "Usage: $0 <ECR_REGISTRY> <AWS_REGION>"
    echo "  ECR_REGISTRY  ECR repository, e.g. 123456789.dkr.ecr.us-east-1.amazonaws.com"
    echo "  AWS_REGION    AWS region (default: us-east-1)"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# ── Prerequisites ──
info "Checking prerequisites..."
for cmd in aws docker jq; do
    if ! command -v "$cmd" &>/dev/null; then
        err "Missing: $cmd"
        exit 1
    fi
done

if ! aws sts get-caller-identity &>/dev/null; then
    err "Invalid AWS credentials. Run: aws configure"
    exit 1
fi

ACCOUNT_ID=$(aws sts get-caller-identity --query 'Account' --output text)
IMAGE_TAG="${IMAGE_TAG:-latest}"
ECR_IMAGE="${ECR_REGISTRY}/ssh-monitor:${IMAGE_TAG}"

info "AWS Account: $ACCOUNT_ID"
info "AWS Region:  $AWS_REGION"
info "ECR Image:  $ECR_IMAGE"

# ── Step 1: Build ──
info "Step 1/5 — Building Docker image..."
if [ ! -f "Dockerfile" ]; then
    err "Dockerfile not found"
    exit 1
fi

if [ "$(uname -s)" = "Darwin" ]; then
    docker build --platform linux/amd64 -t "$ECR_IMAGE" . || docker build -t "$ECR_IMAGE" .
else
    docker build -t "$ECR_IMAGE" .
fi
ok "Docker image built: $ECR_IMAGE"

# ── Step 2: ECR Login ──
info "Step 2/5 — Logging into ECR..."
aws ecr get-login-password --region "$AWS_REGION" \
    | docker login --username AWS --password-stdin "$ECR_REGISTRY"
ok "ECR login successful"

# ── Step 3: Push ──
info "Step 3/5 — Pushing to ECR..."
docker tag "$ECR_IMAGE" "${ECR_REGISTRY}/ssh-monitor:${IMAGE_TAG}"
docker push "${ECR_REGISTRY}/ssh-monitor:${IMAGE_TAG}"
ok "Image pushed"

# ── Step 4: Register Task Definition ──
info "Step 4/5 — Registering ECS Task Definition..."
TASK_DEF_FILE="ecs-task-definition.json"
TASK_DEF_RENDERED="ecs-task-definition.rendered.json"

export ECR_REGISTRY AWS_REGION
envsubst < "$TASK_DEF_FILE" > "$TASK_DEF_RENDERED"

TASK_DEF_ARN=$(aws ecs register-task-definition \
    --cli-input-json "file://${TASK_DEF_RENDERED}" \
    --region "$AWS_REGION" \
    --query 'taskDefinition.taskDefinitionArn' \
    --output text)

ok "Task Definition registered: $TASK_DEF_ARN"
TASK_FAMILY=$(echo "$TASK_DEF_ARN" | cut -d':' -f6 | cut -d'/' -f2)

# ── Step 5: Update Service ──
info "Step 5/5 — Deploying to ECS..."
CLUSTER_NAME="${ECS_CLUSTER_NAME:-default}"
SERVICE_NAME="${ECS_SERVICE_NAME:-ssh-monitor-service}"

if aws ecs describe-services \
    --cluster "$CLUSTER_NAME" \
    --services "$SERVICE_NAME" \
    --region "$AWS_REGION" \
    --query 'services[0].status' \
    --output text 2>/dev/null | grep -q "ACTIVE"; then
    info "Updating existing service: $SERVICE_NAME"
    aws ecs update-service \
        --cluster "$CLUSTER_NAME" \
        --service "$SERVICE_NAME" \
        --task-definition "$TASK_FAMILY" \
        --region "$AWS_REGION" \
        --force-new-deployment \
        --query 'service.taskDefinition' \
        --output text
    ok "Service updated"
else
    info "Service not found. Create manually with:"
    echo "  aws ecs create-service \\"
    echo "    --cluster $CLUSTER_NAME \\"
    echo "    --service-name $SERVICE_NAME \\"
    echo "    --task-definition $TASK_FAMILY \\"
    echo "    --desired-count 1 \\"
    echo "    --launch-type EC2 \\"
    echo "    --region $AWS_REGION"
    warn "Service not auto-created"
fi

# ── CloudWatch Logs ──
info "Setting up CloudWatch Logs..."
if ! aws logs describe-log-groups \
    --log-group-name-prefix "/ecs/ssh-monitor" \
    --region "$AWS_REGION" \
    --query 'logGroups[0].logGroupName' \
    --output text 2>/dev/null | grep -q "ssh-monitor"; then
    aws logs create-log-group \
        --log-group-name "/ecs/ssh-monitor" \
        --region "$AWS_REGION" 2>/dev/null || true
    aws logs put-resource-policy \
        --log-group-name "/ecs/ssh-monitor" \
        --policy-name "ssh-monitor-logs-policy" \
        --policy-document '{
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                    "Effect": "Allow",
                    "Principal": {"Service": "ecs-tasks.amazonaws.com"}
                }
            ]
        }' --region "$AWS_REGION" 2>/dev/null || true
    ok "CloudWatch Log Group created"
else
    ok "CloudWatch Log Group already exists"
fi

# ── Summary ──
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Deployment Complete"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Task Family:   $TASK_FAMILY"
echo "  ECR Image:    $ECR_IMAGE"
echo "  Cluster:       $CLUSTER_NAME"
echo "  Service:       $SERVICE_NAME"
echo "  CloudWatch:    /ecs/ssh-monitor"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
echo "  View logs:"
echo "    aws logs tail /ecs/ssh-monitor --follow --region $AWS_REGION"
echo ""

rm -f "$TASK_DEF_RENDERED"
ok "Done"
