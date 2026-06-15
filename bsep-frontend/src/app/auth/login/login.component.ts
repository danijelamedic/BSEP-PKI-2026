import { Component, OnInit } from '@angular/core';
import { FormBuilder, FormGroup, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { AuthService } from '../auth.service';
import { environment } from '../../../environments/environment';

@Component({
  selector: 'app-login',
  templateUrl: './login.component.html',
  styleUrls: ['./login.component.scss']
})
export class LoginComponent implements OnInit {
  form: FormGroup;
  error = '';
  showPassword = false;
  recaptchaToken: string | null = null;
  turnstileSiteKey = environment.turnstileSiteKey;
  requires2fa = false;
  twoFactorToken = '';
  twoFactorCode = '';

  constructor(private fb: FormBuilder, private authService: AuthService, private router: Router) {
    this.form = this.fb.group({
      email: ['', [Validators.required, Validators.email]],
      password: ['', Validators.required]
    });
  }

  ngOnInit() {
    (window as any).turnstileResolved = (token: string) => {
      this.recaptchaToken = token;
    };

    setTimeout(() => {
      if ((window as any).turnstile) {
        (window as any).turnstile.render('.cf-turnstile');
      }
    }, 500);
  }

  submit() {
    if (this.form.invalid) return;

    if (!this.recaptchaToken) {
      this.error = 'Molimo potvrdite da niste robot.';
      return;
    }

    const loginData = {
      ...this.form.value,
      recaptchaToken: this.recaptchaToken
    };

    this.authService.login(loginData).subscribe({
      next: (res) => {
        if (res.requires2fa) {
          this.requires2fa = true;
          this.twoFactorToken = res.twoFactorToken;
          this.error = '';
          return;
        }

        this.finishLogin(res.token);
      },
      error: () => {
        this.error = 'Pogrešan email ili lozinka.';
        this.recaptchaToken = null;
        if ((window as any).turnstile) {
          (window as any).turnstile.reset();
        }
      }
    });
  }

  submitTwoFactor() {
    if (!/^\d{6}$/.test(this.twoFactorCode)) {
      this.error = 'Unesite 6-cifreni kod iz authenticator aplikacije.';
      return;
    }

    this.authService.loginWithTwoFactor(this.twoFactorToken, this.twoFactorCode).subscribe({
      next: (res) => this.finishLogin(res.token),
      error: () => {
        this.error = '2FA kod nije validan ili je istekao.';
        this.twoFactorCode = '';
      }
    });
  }

  private finishLogin(token: string) {
    this.authService.saveToken(token);
    if (this.authService.mustChangePassword()) {
      this.router.navigate(['/change-password']);
    } else if (this.authService.isAdmin()) {
      this.router.navigate(['/admin']);
    } else {
      this.router.navigate(['/dashboard']);
    }
  }
}
