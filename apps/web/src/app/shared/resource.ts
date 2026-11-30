import { Resource } from '@angular/core';

export function loadedItems<T>(resource: Resource<T[] | undefined>): T[] {
  return resource.hasValue() ? resource.value() : [];
}
