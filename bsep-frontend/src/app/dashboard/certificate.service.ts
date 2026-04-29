import { Injectable } from '@angular/core';
import { HttpClient, HttpHeaders } from '@angular/common/http';
import { Observable } from 'rxjs';
import { AuthService } from '../auth/auth.service';

export interface CertificateResponse {
  id: number;
  serialNumber: string;
  commonName: string;
  organization: string;
  issuerSerialNumber: string;
  certType: string;
  validFrom: string;
  validTo: string;
  revoked: boolean;
  keystoreAlias: string;
  createdAt: string;
}

export interface CreateRootCertificateRequest {
  commonName: string;
  organization: string;
  organizationalUnit: string;
  country: string;
  validityYears: number;
}

@Injectable({ providedIn: 'root' })
export class CertificateService {
  private api = 'http://localhost:8080/api/certificates';

  constructor(private http: HttpClient, private authService: AuthService) {}

  createRootCertificate(data: CreateRootCertificateRequest): Observable<CertificateResponse> {
    return this.http.post<CertificateResponse>(`${this.api}/root`, data, {
      headers: this.buildAuthHeaders()
    });
  }

  getAllCertificates(): Observable<CertificateResponse[]> {
    return this.http.get<CertificateResponse[]>(this.api, {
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
