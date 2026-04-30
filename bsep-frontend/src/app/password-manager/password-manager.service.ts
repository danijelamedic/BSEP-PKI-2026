import { Injectable } from '@angular/core';
import { HttpClient, HttpHeaders } from '@angular/common/http';
import { PasswordEntry } from './password-entry.model';
import { Observable } from 'rxjs';
import { AuthService } from '../auth/auth.service';

@Injectable({
  providedIn: 'root'
})
export class PasswordManagerService {
  private baseUrl = 'http://localhost:8080/api/password-manager/entries';

  constructor(
    private http: HttpClient,
    private authService: AuthService
  ) {}

  private getAuthHeaders(): HttpHeaders {
    const token = this.authService.getToken();

    return new HttpHeaders({
      Authorization: `Bearer ${token}`
    });
  }

  create(entry: PasswordEntry): Observable<any> {
    return this.http.post(this.baseUrl, entry, {
      headers: this.getAuthHeaders()
    });
  }

  getAll(): Observable<PasswordEntry[]> {
    return this.http.get<PasswordEntry[]>(this.baseUrl, {
      headers: this.getAuthHeaders()
    });
  }
}