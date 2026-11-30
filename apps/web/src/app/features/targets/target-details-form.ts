import { Component, input, model } from '@angular/core';
import { inputValue } from '../../shared/dom-events';
import { Group } from '../../shared/models';

@Component({
  selector: 'app-target-details-form',
  templateUrl: './target-details-form.html',
  styleUrl: './target-details-form.css',
})
export class TargetDetailsForm {
  readonly groups = input.required<Group[]>();
  readonly name = model.required<string>();
  readonly address = model.required<string>();
  readonly port = model.required<number>();
  readonly user = model.required<string>();
  readonly groupIds = model.required<string[]>();

  protected readonly text = inputValue;

  protected setPort(event: Event): void {
    this.port.set(Number(inputValue(event)));
  }

  protected toggleGroup(id: string): void {
    const groupIds = this.groupIds();
    if (groupIds.includes(id)) {
      this.groupIds.set(groupIds.filter((groupId) => groupId !== id));
    } else {
      this.groupIds.set([...groupIds, id]);
    }
  }
}
