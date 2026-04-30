import { Component } from '@angular/core';
import { FormBuilder, FormGroup, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { AuthService } from '../auth.service';

@Component({
  selector: 'app-login',
  templateUrl: './login.component.html',
  styleUrls: ['./login.component.scss']
})
export class LoginComponent {
  form: FormGroup;
  error = '';
  showPassword = false;
  rememberMe = true;

  captchaA = 0;
  captchaB = 0;
  captchaQ = '';

  constructor(private fb: FormBuilder, private authService: AuthService, private router: Router) {
    this.form = this.fb.group({
      email: ['', [Validators.required, Validators.email]],
      password: ['', Validators.required],
      captcha: ['', Validators.required]
    });
    this.refreshCaptcha();
  }

  refreshCaptcha() {
    this.captchaA = Math.floor(Math.random() * 10) + 1;
    this.captchaB = Math.floor(Math.random() * 10) + 1;
    this.captchaQ = `${this.captchaA} + ${this.captchaB} = ?`;
    this.form.get('captcha')?.setValue('');
  }

  submit() {
    if (this.form.invalid) return;

    const expectedAnswer = this.captchaA + this.captchaB;
    if (parseInt(this.form.get('captcha')?.value, 10) !== expectedAnswer) {
      this.error = 'Pogrešan odgovor na sigurnosnu proveru.';
      this.refreshCaptcha();
      return;
    }

    const { captcha, ...loginData } = this.form.value;
    this.authService.login(loginData).subscribe({
      next: (res) => {
        this.authService.saveToken(res.token);
        this.router.navigate([this.authService.isAdmin() ? '/admin' : '/dashboard']);
      },
      error: () => {
        this.error = 'Pogrešan email ili lozinka.';
        this.refreshCaptcha();
      }
    });
  }
}