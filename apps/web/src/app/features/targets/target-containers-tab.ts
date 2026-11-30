import { DatePipe } from '@angular/common';
import { Component, input, output } from '@angular/core';
import { ClrDatagridModule } from '@clr/angular/data/datagrid';
import { ClrIcon } from '@clr/angular/icon';
import { Container, ContainerFlag, Target } from '../../shared/models';

const FLAG_TEXT: Record<ContainerFlag, string> = {
  latest: 'latest',
  'no-tag': 'No tag',
  'no-digest': 'Not pinned',
  unresolved: 'Unresolved variable',
};

const FLAG_HELP: Record<ContainerFlag, string> = {
  latest: 'The latest tag changes over time: the running version is unknown.',
  'no-tag': 'Without a tag Docker pulls latest.',
  'no-digest': 'Not pinned to a digest: the tag can be moved to another image.',
  unresolved: 'The image uses a variable without a default; .env files are not read.',
};

@Component({
  selector: 'app-target-containers-tab',
  imports: [ClrDatagridModule, ClrIcon, DatePipe],
  templateUrl: './target-containers-tab.html',
  styleUrl: './target-containers-tab.css',
})
export class TargetContainersTab {
  readonly target = input.required<Target>();
  readonly containers = input.required<Container[]>();
  readonly loading = input(false);
  readonly editCompose = output<void>();

  protected readonly flagText = FLAG_TEXT;
  protected readonly flagHelp = FLAG_HELP;

  protected imageName(container: Container): string | null {
    if (container.registry && container.repository) {
      return `${container.registry}/${container.repository}`;
    }
    return container.image;
  }
}
