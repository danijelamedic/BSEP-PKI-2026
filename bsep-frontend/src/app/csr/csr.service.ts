import { Injectable } from '@angular/core';
import { HttpClient, HttpHeaders } from '@angular/common/http';
import { Observable } from 'rxjs';
import { AuthService } from '../auth/auth.service';
import { CertificateResponse } from '../dashboard/certificate.service';
import { environment } from '../../environments/environment';

export type CsrStatus = 'PENDING' | 'APPROVED' | 'REJECTED';

export interface CreateCsrRequest {
  csrPem: string;
  issuerCertificateId: number;
  validityDays: number;
}

export interface RejectCsrRequest {
  reason: string;
}

export interface CsrResponse {
  id: number;
  commonName: string;
  organization: string;
  organizationalUnit: string;
  country: string;
  locality: string;
  state: string;
  email: string;
  issuerCertificateSerialNumber: string;
  validityDays: number;
  status: CsrStatus;
  rejectionReason?: string;
  createdAt: string;
  processedAt?: string;
  issuerCertificateId: number;
}

@Injectable({
  providedIn: 'root'
})
export class CsrService {
  private api = `${environment.apiUrl}/api/csr`;

  constructor(
    private http: HttpClient,
    private authService: AuthService
  ) {}

  createCsr(data: CreateCsrRequest): Observable<CsrResponse> {
    return this.http.post<CsrResponse>(this.api, data, {
      headers: this.buildAuthHeaders()
    });
  }

  getMyCsrs(): Observable<CsrResponse[]> {
    return this.http.get<CsrResponse[]>(`${this.api}/my`, {
      headers: this.buildAuthHeaders()
    });
  }

  getAvailableIssuers(): Observable<CertificateResponse[]> {
    return this.http.get<CertificateResponse[]>(`${this.api}/issuers`, {
      headers: this.buildAuthHeaders()
    });
  }

  getAllCsrs(): Observable<CsrResponse[]> {
    return this.http.get<CsrResponse[]>(this.api, {
      headers: this.buildAuthHeaders()
    });
  }

  approveCsr(id: number): Observable<CsrResponse> {
    return this.http.post<CsrResponse>(`${this.api}/${id}/approve`, {}, {
      headers: this.buildAuthHeaders()
    });
  }

  rejectCsr(id: number, data: RejectCsrRequest): Observable<CsrResponse> {
    return this.http.post<CsrResponse>(`${this.api}/${id}/reject`, data, {
      headers: this.buildAuthHeaders()
    });
  }

  private buildAuthHeaders(): HttpHeaders {
    const token = this.authService.getToken();

    return new HttpHeaders({
      Authorization: `Bearer ${token ?? ''}`
    });
  }
}
