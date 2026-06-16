import { Component, OnInit } from '@angular/core';
import { SessionService, ActiveSession } from './session.service';

@Component({
  selector: 'app-active-sessions',
  templateUrl: './active-sessions.component.html'
})
export class ActiveSessionsComponent implements OnInit {
  sessions: ActiveSession[] = [];
  loading = false;
  error = '';

  constructor(private sessionService: SessionService) {}

  ngOnInit(): void { this.loadSessions(); }

  loadSessions(): void {
    this.loading = true;
    this.error = '';
    this.sessionService.getActiveSessions().subscribe({
      next: (data) => { this.sessions = data; this.loading = false; },
      error: () => { this.error = 'Greška pri učitavanju sesija.'; this.loading = false; }
    });
  }

  revoke(s: ActiveSession): void {
    if (s.current) { return; }
    this.sessionService.revokeSession(s.id).subscribe({
      next: () => this.loadSessions(),
      error: () => this.error = 'Greška pri opozivanju sesije.'
    });
  }

  revokeAllOthers(): void {
    this.sessionService.revokeAllOtherSessions().subscribe({
      next: () => this.loadSessions(),
      error: () => this.error = 'Greška pri opozivanju sesija.'
    });
  }
}