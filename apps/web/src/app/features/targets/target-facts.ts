import { DatePipe, DecimalPipe } from '@angular/common';
import { Component, computed, input, output } from '@angular/core';
import { Group, Target } from '../../shared/models';
import { SeveritySummary } from '../../shared/severity-summary';

@Component({
  selector: '[app-target-facts]',
  imports: [DatePipe, DecimalPipe, SeveritySummary],
  templateUrl: './target-facts.html',
  styleUrl: './target-facts.css',
})
export class TargetFacts {
  readonly target = input.required<Target>();
  readonly groups = input.required<Group[]>();
  readonly editCompose = output<void>();

  protected readonly groupNamesText = computed(() => {
    const names = this.groups().map((group) => group.name);
    return names.join(', ') || '—';
  });
  protected readonly composePathsTooltip = computed(() => this.target().compose_paths.join('\n'));
  protected readonly firstComposePath = computed(() => this.target().compose_paths[0]);
  protected readonly otherComposePaths = computed(() => this.target().compose_paths.length - 1);
  protected readonly showLastError = computed(() => {
    const target = this.target();
    return target.last_status === 'error' && !!target.last_error;
  });
}
