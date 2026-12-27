import { licensesResponse } from '../../edge/page.mjs';
import { cached } from '../../edge/shared.mjs';

export const onRequestGet = (context) => cached(context, () => licensesResponse('en'));
export const onRequestHead = onRequestGet;
