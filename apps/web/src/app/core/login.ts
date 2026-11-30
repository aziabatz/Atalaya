import { Component, inject, signal } from '@angular/core';
import { inputValue } from '../shared/dom-events';
import { errorText } from '../shared/http-error';
import { Session } from './session';

@Component({
  selector: 'app-login',
  templateUrl: './login.html',
  styleUrl: './login.css',
})
export class Login {
  private readonly session = inject(Session);

  protected readonly inputValue = inputValue;
  protected readonly password = signal('');
  protected readonly loggingIn = signal(false);
  protected readonly error = signal<string | null>(null);

  protected async logIn(event: Event): Promise<void> {
    event.preventDefault();
    this.loggingIn.set(true);
    this.error.set(null);
    try {
      await this.session.logIn(this.password());
    } catch (error) {
      this.password.set('');
      this.error.set(errorText(error, 'Could not connect to Atalaya.'));
    } finally {
      this.loggingIn.set(false);
    }
  }
}
