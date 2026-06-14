import { Injectable } from '@angular/core';
import { HttpClient, HttpHeaders } from '@angular/common/http';
import { Observable } from 'rxjs';
import { AuthService } from '../auth/auth.service';
import {
  CertificateTemplateResponse,
  CreateCertificateTemplateRequest
} from './certificate-template.model';

import { environment } from '../../environments/environment';

@Injectable({
  providedIn: 'root'
})
export class CertificateTemplateService {
  private api = `${environment.apiUrl}/api/templates`;

  constructor(
    private http: HttpClient,
    private authService: AuthService
  ) {}

  create(data: CreateCertificateTemplateRequest): Observable<CertificateTemplateResponse> {
    return this.http.post<CertificateTemplateResponse>(this.api, data, {
      headers: this.buildAuthHeaders()
    });
  }

  getMyTemplates(): Observable<CertificateTemplateResponse[]> {
    return this.http.get<CertificateTemplateResponse[]>(`${this.api}/my`, {
      headers: this.buildAuthHeaders()
    });
  }

  getById(id: number): Observable<CertificateTemplateResponse> {
    return this.http.get<CertificateTemplateResponse>(`${this.api}/${id}`, {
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