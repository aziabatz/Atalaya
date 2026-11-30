import { Component, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Finding } from '../../shared/models';
import { SeverityLabel } from '../../shared/severity-label';

@Component({
  selector: '[app-urgent-findings-card]',
  imports: [RouterLink, SeverityLabel],
  templateUrl: './urgent-findings-card.html',
  styleUrl: './urgent-findings-card.css',
})
export class UrgentFindingsCard {
  readonly findings = input.required<Finding[]>();
}
