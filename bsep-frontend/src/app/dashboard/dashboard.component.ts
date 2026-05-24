import { Component, OnInit } from '@angular/core';
import { Router } from '@angular/router';
import { AuthService } from '../auth/auth.service';
import { CertificateService, CertificateResponse, CreateRootCertificateRequest } from './certificate.service';

export type UserRole = 'ADMIN' | 'CA_USER' | 'END_USER';

@Component({
  selector: 'app-dashboard',
  templateUrl: './dashboard.component.html',
  styleUrls: ['./dashboard.component.scss']
})
export class DashboardComponent implements OnInit {
  activeSection: 'pregled' | 'sertifikati' | 'profil' = 'pregled';
  userRole: UserRole = 'END_USER';
  userName = 'Korisnik';
  userOrg = '';

  certificates: CertificateResponse[] = [];
  issuerCertificates: CertificateResponse[] = [];
  selectedCertificate: CertificateResponse | null = null;
  loadingCerts = false;
  certError = '';

  showCreateRootModal = false;
  creatingRoot = false;
  createRootError = '';
  createRootSuccess = false;

  rootForm: CreateRootCertificateRequest = {
    commonName: '',
    organization: '',
    organizationalUnit: '',
    country: '',
    validityYears: 10,
    keyUsages: [],
    subjectKeyIdentifier: false,
    authorityKeyIdentifier: false
  };

  get totalCerts(): number { return this.certificates.length; }
  get activeCerts(): number { return this.certificates.filter(c => !c.revoked).length; }
  get revokedCerts(): number { return this.certificates.filter(c => c.revoked).length; }
  get expiringSoon(): number {
    const cutoff = new Date();
    cutoff.setDate(cutoff.getDate() + 30);
    return this.certificates.filter(c => {
      const exp = new Date(c.validTo);
      return !c.revoked && exp <= cutoff && exp >= new Date();
    }).length;
  }

  constructor(
    private authService: AuthService,
    private router: Router,
    private certService: CertificateService
  ) {}

  ngOnInit(): void {
    const role = this.authService.getUserRole();

    if (role === 'ADMIN') {
      this.router.navigate(['/admin']);
      return;
    }

    if (role === 'CA_USER' || role === 'END_USER') {
      this.userRole = role;
    }

    this.userName = this.authService.getUserName();
    this.userOrg = this.authService.getOrganization();

    this.loadCertificates();
    this.loadIssuerCertificates();
  }

  loadCertificates(): void {
    this.loadingCerts = true;
    this.certError = '';
    this.certService.getMyCertificates().subscribe({
      next: (certs: CertificateResponse[]) => {
        this.certificates = [...certs].sort(
          (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
        );
        this.syncSelectedCertificate();
        this.loadingCerts = false;
      },
      error: () => {
        this.certError = 'Greška pri učitavanju sertifikata.';
        this.loadingCerts = false;
      }
    });
  }

  loadIssuerCertificates(): void {
    this.certService.getAvailableIssuers().subscribe({
      next: (certificates: CertificateResponse[]) => {
        this.issuerCertificates = certificates;
      },
      error: () => {
        this.issuerCertificates = [];
      }
    });
  }

  openCreateRootModal(): void {
    this.rootForm = {
      commonName: '',
      organization: '',
      organizationalUnit: '',
      country: '',
      validityYears: 10,
      keyUsages: [],
      subjectKeyIdentifier: false,
      authorityKeyIdentifier: false
    };
    this.createRootError = '';
    this.createRootSuccess = false;
    this.showCreateRootModal = true;
  }

  closeCreateRootModal(): void {
    this.showCreateRootModal = false;
  }

  submitCreateRoot(): void {
    if (!this.rootForm.commonName || !this.rootForm.organization || !this.rootForm.country) {
      this.createRootError = 'Popunite sva obavezna polja.';
      return;
    }
    this.creatingRoot = true;
    this.createRootError = '';
    this.certService.createRootCertificate(this.rootForm).subscribe({
      next: (cert: CertificateResponse) => {
        this.creatingRoot = false;
        this.createRootSuccess = true;
        this.certificates = [cert, ...this.certificates];
        this.syncSelectedCertificate();
        setTimeout(() => this.closeCreateRootModal(), 1800);
      },
      error: (err: any) => {
        this.creatingRoot = false;
        this.createRootError = err?.error?.message ?? 'Greška pri kreiranju sertifikata.';
      }
    });
  }

  downloadCertificate(serial: string, commonName: string): void {
    this.certService.downloadCertificate(serial).subscribe({
      next: (blob) => {
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `${commonName}.crt`;
        a.click();
        window.URL.revokeObjectURL(url);
      },
      error: () => {
        this.certError = 'Greška pri preuzimanju sertifikata.';
      }
    });
  }

  revokeCertificate(): void {}

  logout(): void {
    this.authService.logout();
    this.router.navigate(['/login']);
  }

  goHome(): void {
    this.router.navigate(['/']);
  }

  openPasswordManager(): void {
    this.router.navigate(['/password-manager']);
  }

  setSection(s: typeof this.activeSection): void {
    this.activeSection = s;
  }

  certTypeLabel(type: string): string {
    const labels: Record<string, string> = {
      ROOT: 'Root CA',
      INTERMEDIATE: 'Intermediate',
      END_ENTITY: 'End-Entity'
    };
    return labels[type] ?? type;
  }

  formatDate(dateStr: string): string {
    return new Date(dateStr).toLocaleDateString('sr-RS', {
      day: '2-digit',
      month: '2-digit',
      year: 'numeric'
    });
  }

  formatDateTime(dateStr: string): string {
    return new Date(dateStr).toLocaleString('sr-RS', {
      day: '2-digit',
      month: '2-digit',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit'
    });
  }

  getIssuerName(issuerSerialNumber: string): string {
    const issuer = [...this.certificates, ...this.issuerCertificates].find(
      certificate => certificate.serialNumber === issuerSerialNumber
    );
    return issuer?.commonName ?? issuerSerialNumber;
  }

  selectCertificate(certificate: CertificateResponse): void {
    this.selectedCertificate = certificate;
  }

  private syncSelectedCertificate(): void {
    if (this.certificates.length === 0) {
      this.selectedCertificate = null;
      return;
    }

    if (!this.selectedCertificate) {
      this.selectedCertificate = this.certificates[0];
      return;
    }

    const updatedSelection = this.certificates.find(
      certificate => certificate.serialNumber === this.selectedCertificate?.serialNumber
    );

    this.selectedCertificate = updatedSelection ?? this.certificates[0];
  }
}
