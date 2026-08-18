terraform {
  required_version = ">= 1.5.0"

  backend "s3" {
    bucket = "zap-ci-pipeline-tfstate"
    key    = "terraform/state.tfstate"
    region = "us-east-1"
  }

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    docker = {
      source  = "kreuzwerker/docker"
      version = "~> 3.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

provider "docker" {
  host = "unix:///var/run/docker.sock"
}

variable "aws_region" {
  default = "us-east-1"
}

variable "vpc_cidr" {
  default = "10.0.0.0/16"
}

variable "subnet_cidr" {
  default = "10.0.1.0/24"
}

resource "aws_vpc" "zap_vpc" {
  cidr_block           = var.vpc_cidr
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name = "zap-dast-vpc"
    Project = "devsecops-zap-pipeline"
  }
}

resource "aws_subnet" "zap_subnet" {
  vpc_id                  = aws_vpc.zap_vpc.id
  cidr_block              = var.subnet_cidr
  map_public_ip_on_launch = true

  tags = {
    Name = "zap-dast-subnet"
  }
}

resource "aws_internet_gateway" "zap_igw" {
  vpc_id = aws_vpc.zap_vpc.id

  tags = {
    Name = "zap-dast-igw"
  }
}

resource "aws_route_table" "zap_rt" {
  vpc_id = aws_vpc.zap_vpc.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.zap_igw.id
  }

  tags = {
    Name = "zap-dast-rt"
  }
}

resource "aws_route_table_association" "zap_rta" {
  subnet_id      = aws_subnet.zap_subnet.id
  route_table_id = aws_route_table.zap_rt.id
}

resource "aws_security_group" "zap_sg" {
  name        = "zap-dast-sg"
  description = "Security group for ZAP DAST scanner"
  vpc_id      = aws_vpc.zap_vpc.id

  ingress {
    description = "ZAP Web UI"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }

  ingress {
    description = "Juice Shop"
    from_port   = 3000
    to_port     = 3000
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "zap-dast-sg"
  }
}

resource "docker_image" "zap" {
  name = "owasp/zap2docker-stable:2.14.0"
  keep_locally = true
}

resource "docker_image" "juiceshop" {
  name = "bkimminich/juice-shop:latest"
  keep_locally = true
}

resource "docker_network" "zap_network" {
  name = "zap-net"
}

resource "docker_container" "zap" {
  name  = "zap-proxy"
  image = docker_image.zap.image_id
  ports {
    internal = 8080
    external = 8080
  }
  networks_advanced {
    name = docker_network.zap_network.name
  }
  command = ["zap.sh", "-daemon", "-host", "0.0.0.0", "-port", "8080"]
}

resource "docker_container" "juiceshop" {
  name  = "juiceshop"
  image = docker_image.juiceshop.image_id
  ports {
    internal = 3000
    external = 3000
  }
  networks_advanced {
    name = docker_network.zap_network.name
  }
  depends_on = [docker_container.zap]
}

output "vpc_id" {
  value = aws_vpc.zap_vpc.id
}

output "subnet_id" {
  value = aws_subnet.zap_subnet.id
}

output "zap_url" {
  value = "http://localhost:8080"
}

output "target_url" {
  value = "http://localhost:3000"
}
