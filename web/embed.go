package web

import "embed"

// FS embeds the pure native HTML, CSS, and Vanilla JS frontend assets.
//
//go:embed index.html css/* js/* js/modules/*
var FS embed.FS
