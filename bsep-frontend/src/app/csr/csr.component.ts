import { Component, OnInit } from '@angular/core';
import {
  CsrService,
  CsrResponse,
  CreateCsrRequest
} from './csr.service';

import {
  CertificateService,
  CertificateResponse
} from '../dashboard/certificate.service';

import { AuthService } from '../auth/auth.service';

@Component({
  selector: 'app-csr',
  templateUrl: './csr.component.html',
  styleUrls: ['./csr.component.scss']
})
export class CsrComponent implements OnInit {

  csrPem = '';
  issuerSerialNumber = '';
  validityDays = 365;

  myCsrs: CsrResponse[] = [];
  allCsrs: CsrResponse[] = [];

  availableIssuers: CertificateResponse[] = [];

  successMessage = '';
  errorMessage = '';

  rejectingCsrId: number | null = null; 
  rejectionReason = '';

  constructor(
    private csrService: CsrService,
    private certificateService: CertificateService,
    public authService: AuthService
  ) {}

  ngOnInit(): void {
    this.loadIssuers();
    this.loadCsrs();
  }

  loadIssuers(): void {
    this.certificateService.getAvailableIssuers().subscribe({
      next: (certificates) => {
        this.availableIssuers = certificates;
      },
      error: () => {
        this.errorMessage = 'Failed to load issuers.';
      }
    });
  }

  loadCsrs(): void {

    if (this.authService.isAdmin() || this.authService.isCAUser()) {

      this.csrService.getAllCsrs().subscribe({
        next: (data) => {
          this.allCsrs = this.sortCsrs(data);
        }
      });

    } else {

      this.csrService.getMyCsrs().subscribe({
        next: (data) => {
          this.myCsrs = this.sortCsrs(data);
        }
      });

    }
  }

  sortCsrs(csrs: CsrResponse[]): CsrResponse[] {
    const statusOrder: Record<string, number> = {
      PENDING: 0,
      REJECTED: 1,
      APPROVED: 2
    };

    return [...csrs].sort((a, b) => statusOrder[a.status] - statusOrder[b.status]);
  }

  submitCsr(): void {

    this.successMessage = '';
    this.errorMessage = '';

    const request = {
      csrPem: this.csrPem,
      issuerCertificateId: Number(this.issuerSerialNumber),
      validityDays: this.validityDays
    };

    this.csrService.createCsr(request).subscribe({
      next: () => {

        this.successMessage = 'CSR successfully submitted.';

        this.csrPem = '';
        this.issuerSerialNumber = '';
        this.validityDays = 365;

        this.loadCsrs();
      },

      error: (err) => {
        this.errorMessage =
          err?.error?.message ?? 'Failed to submit CSR.';
      }
    });
  }

  approve(id: number): void {

    this.csrService.approveCsr(id).subscribe({
      next: () => {
        this.loadCsrs();
      },
      error: () => {
        this.errorMessage = 'Failed to approve CSR.';
      }
    });
  }

  startReject(id: number): void {
    this.rejectingCsrId = id;
    this.rejectionReason = '';
  }

  cancelReject(): void {
    this.rejectingCsrId = null;
    this.rejectionReason = '';
  }

  confirmReject(): void {
    if (!this.rejectingCsrId || !this.rejectionReason.trim()) {
      this.errorMessage = 'Rejection reason is required.';
      return;
    }

    this.csrService.rejectCsr(this.rejectingCsrId, {
      reason: this.rejectionReason.trim()
    }).subscribe({
      next: () => {
        this.rejectingCsrId = null;
        this.rejectionReason = '';
        this.loadCsrs();
      },
      error: () => {
        this.errorMessage = 'Failed to reject CSR.';
      }
    });
  }
}
