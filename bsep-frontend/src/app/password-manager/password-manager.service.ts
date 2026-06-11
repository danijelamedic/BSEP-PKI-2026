import { Injectable } from '@angular/core';
import { HttpClient, HttpHeaders } from '@angular/common/http';
import { Observable } from 'rxjs';
import { AuthService } from '../auth/auth.service';
import { PasswordEntry, UserOption } from './password-entry.model';

@Injectable({
  providedIn: 'root'
})
export class PasswordManagerService {

  private managerApi = 'http://localhost:8080/api/password-manager';
  private passwordApi = 'http://localhost:8080/api/password-manager/entries';
  private usersApi = 'http://localhost:8080/api/users';
  private certificatesApi = 'http://localhost:8080/api/certificates';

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
    return this.http.post(this.passwordApi, entry, {
      headers: this.getAuthHeaders()
    });
  }

  getAll(): Observable<PasswordEntry[]> {
    return this.http.get<PasswordEntry[]>(this.passwordApi, {
      headers: this.getAuthHeaders()
    });
  }

  getUsers(): Observable<UserOption[]> {
    return this.http.get<UserOption[]>(this.usersApi, {
      headers: this.getAuthHeaders()
    });
  }

  getUserPublicKey(userId: number): Observable<string> {
    return this.http.get(
      `${this.certificatesApi}/users/${userId}/public-key`,
      {
        headers: this.getAuthHeaders(),
        responseType: 'text'
      }
    );
  }

  sharePassword(entryId: number, payload: any): Observable<any> {
    return this.http.post(
      `${this.passwordApi}/${entryId}/share`,
      payload,
      {
        headers: this.getAuthHeaders()
      }
    );
  }

  getSharedEntries(): Observable<PasswordEntry[]> {
    return this.http.get<PasswordEntry[]>(
      `${this.managerApi}/shared-entries`,
      {
        headers: this.getAuthHeaders()
      }
    );
  }
}