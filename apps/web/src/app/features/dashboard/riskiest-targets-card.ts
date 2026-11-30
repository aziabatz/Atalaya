import { Component, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Target } from '../../shared/models';
import { SeveritySummary } from '../../shared/severity-summary';

@Component({
  selector: '[app-riskiest-targets-card]',
  imports: [RouterLink, SeveritySummary],
  templateUrl: './riskiest-targets-card.html',
  styleUrl: './riskiest-targets-card.css',
})
export class RiskiestTargetsCard {
  readonly targets = input.required<Target[]>();
}
