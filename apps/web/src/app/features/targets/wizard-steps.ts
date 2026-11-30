import { Component, input } from '@angular/core';

export interface WizardStep {
  id: string;
  title: string;
}

@Component({
  selector: 'app-wizard-steps',
  templateUrl: './wizard-steps.html',
  styleUrl: './wizard-steps.css',
})
export class WizardSteps {
  readonly steps = input.required<readonly WizardStep[]>();
  readonly currentIndex = input.required<number>();
}
