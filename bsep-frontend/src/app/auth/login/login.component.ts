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

  constructor(private fb: FormBuilder, private authService: AuthService, private router: Router) {
    this.form = this.fb.group({
      email: ['', [Validators.required, Validators.email]],
      password: ['', Validators.required]
    });
  }

  submit() {
    if (this.form.invalid) return;
    this.authService.login(this.form.value).subscribe({
      next: (res) => {
        this.authService.saveToken(res.token);
        this.router.navigate([this.authService.isAdmin() ? '/admin' : '/dashboard']);
      },
      error: () => this.error = 'Pogrešan email ili lozinka'
    });
  }
}
