import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { environment } from '../../environments/environment';

export interface ActiveSession {
  id: number;
  jti: string;
  ipAddress: string;
  userAgent: string;
  deviceInfo: string;
  lastActivity: string;
  createdAt: string;
  expiresAt: string;
  current: boolean;
}

@Injectable({ providedIn: 'root' })
export class SessionService {
  private readonly base = `${environment.apiUrl}/api/sessions`;

  constructor(private http: HttpClient) {}

  getActiveSessions(): Observable<ActiveSession[]> {
    return this.http.get<ActiveSession[]>(this.base);
  }

  revokeSession(sessionId: number): Observable<{ message: string }> {
    return this.http.delete<{ message: string }>(`${this.base}/${sessionId}`);
  }

  revokeAllOtherSessions(): Observable<{ message: string }> {
    return this.http.delete<{ message: string }>(`${this.base}/others`);
  }
}