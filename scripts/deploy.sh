#!/usr/bin/env bash
# PROMETHEUS v2.0 - Development & Deployment Scripts

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Logging functions
log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Check prerequisites
check_prereqs() {
    log_info "Checking prerequisites..."
    
    command -v docker >/dev/null 2>&1 || { log_error "Docker is required but not installed."; exit 1; }
    command -v docker-compose >/dev/null 2>&1 || { log_error "Docker Compose is required but not installed."; exit 1; }
    
    log_info "Prerequisites OK"
}

# Start development environment
dev_start() {
    log_info "Starting development environment..."
    check_prereqs
    
    docker-compose up -d postgres mongodb redis elasticsearch
    log_info "Waiting for databases to be ready..."
    sleep 10
    
    log_info "Starting API server..."
    cd backend
    pip install -r requirements.txt
    uvicorn app.main:app --reload --host 0.0.0.0 --port 8000 &
    
    log_info "Starting frontend..."
    cd ../frontend
    npm install
    npm run dev &
    
    log_info "Development environment started!"
    log_info "API: http://localhost:8000"
    log_info "Frontend: http://localhost:3000"
    log_info "API Docs: http://localhost:8000/docs"
}

# Stop development environment
dev_stop() {
    log_info "Stopping development environment..."
    
    pkill -f "uvicorn app.main:app" || true
    pkill -f "vite" || true
    docker-compose down
    
    log_info "Development environment stopped"
}

# Run tests
run_tests() {
    log_info "Running tests..."
    
    cd backend
    pip install -r requirements.txt
    pytest tests/ -v --tb=short
    
    log_info "Tests completed"
}

# Build production images
build_prod() {
    log_info "Building production images..."
    check_prereqs
    
    # Build API image
    log_info "Building API image..."
    docker build -t prometheus-governance/api:latest -f backend/Dockerfile backend/
    
    # Build frontend image
    log_info "Building frontend image..."
    docker build -t prometheus-governance/frontend:latest -f frontend/Dockerfile frontend/
    
    log_info "Production images built successfully"
}

# Deploy to Kubernetes
deploy_k8s() {
    log_info "Deploying to Kubernetes..."
    
    command -v kubectl >/dev/null 2>&1 || { log_error "kubectl is required but not installed."; exit 1; }
    
    # Create namespace
    kubectl apply -f k8s/namespace.yaml
    
    # Apply configurations
    kubectl apply -f k8s/configmap.yaml
    kubectl apply -f k8s/secrets.yaml
    
    # Deploy databases
    kubectl apply -f k8s/database.yaml
    
    # Wait for databases
    log_info "Waiting for databases..."
    kubectl wait --for=condition=ready pod -l app.kubernetes.io/component=postgres -n prometheus-governance --timeout=120s
    
    # Deploy application
    kubectl apply -f k8s/deployment.yaml
    kubectl apply -f k8s/frontend.yaml
    kubectl apply -f k8s/ingress.yaml
    kubectl apply -f k8s/pdb.yaml
    
    log_info "Kubernetes deployment complete"
}

# Show usage
usage() {
    echo "PROMETHEUS v2.0 - Deployment Script"
    echo ""
    echo "Usage: $0 <command>"
    echo ""
    echo "Commands:"
    echo "  dev-start    Start development environment"
    echo "  dev-stop     Stop development environment"
    echo "  test         Run tests"
    echo "  build        Build production Docker images"
    echo "  deploy-k8s   Deploy to Kubernetes"
    echo "  help         Show this help"
}

# Main
case "$1" in
    dev-start)
        dev_start
        ;;
    dev-stop)
        dev_stop
        ;;
    test)
        run_tests
        ;;
    build)
        build_prod
        ;;
    deploy-k8s)
        deploy_k8s
        ;;
    help|--help|-h)
        usage
        ;;
    *)
        log_error "Unknown command: $1"
        usage
        exit 1
        ;;
esac
