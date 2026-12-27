import { cached } from '../../../edge/shared.mjs';
import { ogResponse } from '../../../edge/og.mjs';

export const onRequestGet = (context) => cached(context, () => ogResponse(context.env, context.request.url, context.params.lang, context.params.name));
export const onRequestHead = onRequestGet;
