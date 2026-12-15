# infra/main.tf — PayFlow GCP Infrastructure (hardened — C5)

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = "payflow-fintech-prod"
  region  = "europe-west1"
}

# 0. Dedicated private VPC (replaces the "default" network)
resource "google_compute_network" "payflow_vpc" {
  name                    = "payflow-vpc"
  auto_create_subnetworks = false
}

# 0b. Private IP range reserved for Google-managed services (Cloud SQL)
resource "google_compute_global_address" "private_ip_range" {
  name          = "payflow-private-ip-range"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 16
  network       = google_compute_network.payflow_vpc.id
}

# 0c. Private Service Access: peering between our VPC and Google's service network
resource "google_service_networking_connection" "private_vpc_connection" {
  network                 = google_compute_network.payflow_vpc.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.private_ip_range.name]
}

# 1. GCS bucket for merchant invoices & payment exports
#    - no public access (allUsers binding removed + public access prevention enforced)
#    - uniform bucket-level access (IAM only, no legacy ACLs)
#    - versioning (recovery after deletion / ransomware)
#    - access logs sent to a dedicated log bucket
resource "google_storage_bucket" "payflow_invoices" {
  name                        = "payflow-fintech-invoices-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  logging {
    log_bucket = google_storage_bucket.payflow_access_logs.name
  }
}

# Destination bucket for access logs
resource "google_storage_bucket" "payflow_access_logs" {
  # checkov:skip=CKV_GCP_62:This bucket IS the access-log destination; logging it into itself would create an infinite loop
  name                        = "payflow-fintech-access-logs-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }
}

# 2. Firewall: SSH only through Google IAP (35.235.240.0/20), no direct internet access.
#    PostgreSQL 5432 is no longer exposed: Cloud SQL is reachable only via private IP.
resource "google_compute_firewall" "allow_ssh_from_iap" {
  name    = "payflow-allow-ssh-from-iap"
  network = google_compute_network.payflow_vpc.name

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["35.235.240.0/20"]
}

# 3. Cloud SQL PostgreSQL — private IP only, TLS enforced, backups + audit logging
resource "google_sql_database_instance" "payflow_db" {
  name                = "payflow-postgres-prod"
  database_version    = "POSTGRES_18"
  region              = "europe-west1"
  deletion_protection = true

  settings {
    tier = "db-f1-micro"

    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.payflow_vpc.id
      ssl_mode        = "TRUSTED_CLIENT_CERTIFICATE_REQUIRED" # TLS + client certificate (mTLS)
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
    }

    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }
    database_flags {
      name  = "log_disconnections"
      value = "on"
    }
    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }
    database_flags {
      name  = "log_hostname"
      value = "on"
    }
    database_flags {
      name  = "log_connections"
      value = "on"
    }
    database_flags {
      name  = "log_duration"
      value = "on"
    }
    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }
    database_flags {
      name  = "log_min_messages"
      value = "error"
    }
    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }
    database_flags {
      name  = "log_statement"
      value = "ddl"
    }
    database_flags {
      name  = "log_min_duration_statement"
      value = "-1"
    }
    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }
  }

  # The private IP (private_network) only works once the peering with Google exists
  depends_on = [google_service_networking_connection.private_vpc_connection]
}
