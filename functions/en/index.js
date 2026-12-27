import { homeResponse } from '../../edge/home.mjs';

// The English Board: the home page's shell with an English head and links.
export const onRequestGet = (context) => homeResponse(context, 'en');
export const onRequestHead = onRequestGet;
