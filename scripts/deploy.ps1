# PROMETHEUS v2.0 - PowerShell Deployment Script

param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("dev-start", "dev-stop", "test", "build", "deploy-k8s", "help")]
    [string]$Command
)

$ErrorActionPreference = "Stop"

function Write-Info {
    param([string]$Message)
    Write-Host "[INFO] $Message" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host "[WARN] $Message" -ForegroundColor Yellow
}

function Write-Error {
    param([string]$Message)
    Write-Host "[ERROR] $Message" -ForegroundColor Red
}

function Check-Prerequisites {
    Write-Info "Checking prerequisites..."
    
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        Write-Error "Docker is required but not installed."
        exit 1
    }
    
    if (-not (Get-Command docker-compose -ErrorAction SilentlyContinue)) {
        Write-Error "Docker Compose is required but not installed."
        exit 1
    }
    
    Write-Info "Prerequisites OK"
}

function Start-DevEnvironment {
    Write-Info "Starting development environment..."
    Check-Prerequisites
    
    docker-compose up -d postgres mongodb redis elasticsearch
    Write-Info "Waiting for databases to be ready..."
    Start-Sleep -Seconds 10
    
    Write-Info "Starting API server..."
    Push-Location backend
    pip install -r requirements.txt
    Start-Process -NoNewWindow uvicorn -ArgumentList "app.main:app", "--reload", "--host", "0.0.0.0", "--port", "8000"
    Pop-Location
    
    Write-Info "Starting frontend..."
    Push-Location frontend
    npm install
    Start-Process -NoNewWindow npm -ArgumentList "run", "dev"
    Pop-Location
    
    Write-Info "Development environment started!"
    Write-Info "API: http://localhost:8000"
    Write-Info "Frontend: http://localhost:3000"
    Write-Info "API Docs: http://localhost:8000/docs"
}

function Stop-DevEnvironment {
    Write-Info "Stopping development environment..."
    
    Get-Process -Name "uvicorn" -ErrorAction SilentlyContinue | Stop-Process -Force
    Get-Process -Name "node" -ErrorAction SilentlyContinue | Where-Object { $_.Path -match "vite" } | Stop-Process -Force
    docker-compose down
    
    Write-Info "Development environment stopped"
}

function Run-Tests {
    Write-Info "Running tests..."
    
    Push-Location backend
    pip install -r requirements.txt
    pytest tests/ -v --tb=short
    Pop-Location
    
    Write-Info "Tests completed"
}

function Build-ProductionImages {
    Write-Info "Building production images..."
    Check-Prerequisites
    
    Write-Info "Building API image..."
    docker build -t prometheus-governance/api:latest -f backend/Dockerfile backend/
    
    Write-Info "Building frontend image..."
    docker build -t prometheus-governance/frontend:latest -f frontend/Dockerfile frontend/
    
    Write-Info "Production images built successfully"
}

function Deploy-Kubernetes {
    Write-Info "Deploying to Kubernetes..."
    
    if (-not (Get-Command kubectl -ErrorAction SilentlyContinue)) {
        Write-Error "kubectl is required but not installed."
        exit 1
    }
    
    kubectl apply -f k8s/namespace.yaml
    kubectl apply -f k8s/configmap.yaml
    kubectl apply -f k8s/secrets.yaml
    kubectl apply -f k8s/database.yaml
    
    Write-Info "Waiting for databases..."
    kubectl wait --for=condition=ready pod -l app.kubernetes.io/component=postgres -n prometheus-governance --timeout=120s
    
    kubectl apply -f k8s/deployment.yaml
    kubectl apply -f k8s/frontend.yaml
    kubectl apply -f k8s/ingress.yaml
    kubectl apply -f k8s/pdb.yaml
    
    Write-Info "Kubernetes deployment complete"
}

function Show-Usage {
    Write-Host "PROMETHEUS v2.0 - Deployment Script"
    Write-Host ""
    Write-Host "Usage: .\deploy.ps1 -Command <command>"
    Write-Host ""
    Write-Host "Commands:"
    Write-Host "  dev-start    Start development environment"
    Write-Host "  dev-stop     Stop development environment"
    Write-Host "  test         Run tests"
    Write-Host "  build        Build production Docker images"
    Write-Host "  deploy-k8s   Deploy to Kubernetes"
    Write-Host "  help         Show this help"
}

switch ($Command) {
    "dev-start" { Start-DevEnvironment }
    "dev-stop" { Stop-DevEnvironment }
    "test" { Run-Tests }
    "build" { Build-ProductionImages }
    "deploy-k8s" { Deploy-Kubernetes }
    "help" { Show-Usage }
}
