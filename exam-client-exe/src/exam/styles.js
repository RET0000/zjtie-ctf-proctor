"use strict";

const ExamStyles = Object.freeze({
  page: `
    :host {
      all: initial;
      color-scheme: light;
      --ink: #143552;
      --muted: #4b6279;
      --primary: #175894;
      --primary-hover: #11497d;
      --line: #d5e1ee;
      --hover: #edf5fd;
      --panel-shadow: 0 8px 28px #173b6126;
      --sans: Inter, 'Noto Sans CJK SC', 'Microsoft YaHei', sans-serif;
      --mono: 'IBM Plex Mono', Consolas, monospace;
    }

    *,
    *::before,
    *::after {
      box-sizing: border-box;
    }

    * {
      scrollbar-width: thin;
      scrollbar-color: #a4bed8 #eff5fb;
    }

    .panel,
    .toolbox .tools {
      border: 1px solid var(--line);
      border-radius: 13px;
      background: #fff;
      color: var(--ink);
      box-shadow: var(--panel-shadow);
    }

    button {
      border: 1px solid var(--line);
      border-radius: 8px;
      background: #fff;
      color: var(--ink);
      font: inherit;
      font-weight: 600;
      cursor: pointer;
    }

    button:hover:not(:disabled) {
      border-color: #a9c2dc;
      background: var(--hover);
    }

    button:focus-visible,
    input:focus-visible,
    textarea:focus-visible {
      outline: 2px solid var(--primary);
      outline-offset: 2px;
    }

    .panel {
      position: fixed;
      inset: 0;
      width: min(520px, calc(100vw - 28px));
      max-height: calc(100vh - 28px);
      margin: auto;
      padding: 0;
      overflow: hidden;
      font: 13px/1.55 var(--sans);
      pointer-events: auto;
    }

    .panel[open] {
      display: flex;
      flex-direction: column;
    }

    .identity-notice {
      position: fixed;
      left: 12px;
      bottom: 12px;
      max-width: min(380px, calc(100vw - 24px));
      margin: 0;
      padding: 7px 11px;
      border: 1px solid var(--line);
      border-radius: 8px;
      background: #fff;
      color: var(--ink);
      box-shadow: var(--panel-shadow);
      font: 12px/1.5 var(--sans);
      overflow-wrap: anywhere;
      pointer-events: none;
    }

    .identity-notice[data-ok='true'] {
      border-color: #b7dfd1;
      background: #f2fbf7;
      color: #195944;
    }

    .panel::backdrop {
      background: #102c4970;
    }

    .panel .share-header {
      display: flex;
      flex: none;
      align-items: center;
      gap: 9px;
      padding: 12px 16px;
      background: #f6faff;
      color: var(--primary);
      border-bottom: 1px solid var(--line);
    }

    .panel .share-header h2 {
      margin: 0;
    }

    .screen-icon {
      position: relative;
      flex: none;
      width: 15px;
      height: 11px;
      margin-bottom: 2px;
      border: 1.5px solid currentColor;
      border-radius: 3px;
    }

    .screen-icon::after {
      content: '';
      position: absolute;
      inset: auto 3px -4px;
      border-bottom: 1.5px solid currentColor;
    }

    .panel .card {
      display: flex;
      flex-direction: column;
      padding: 14px 15px 15px;
      overflow: auto;
      overscroll-behavior: contain;
    }

    .panel h2 {
      margin: 0 0 6px;
      font-size: 16px;
    }

    .panel p {
      margin: 0;
      color: var(--muted);
      white-space: pre-line;
      overflow-wrap: anywhere;
    }

    .notice-row {
      display: flex;
      align-items: flex-start;
      gap: 7px;
      margin: 12px 0;
      color: var(--muted);
      cursor: pointer;
    }

    .notice-row input {
      flex-shrink: 0;
      width: 15px;
      height: 15px;
      margin: 2px 0 0;
      accent-color: var(--primary);
    }

    .panel button,
    .toolbox .encode {
      border-color: transparent;
      background: var(--primary);
      color: #fff;
    }

    .panel button {
      width: 100%;
      min-height: 39px;
      padding: 8px 12px;
    }

    .panel button:hover:not(:disabled),
    .toolbox .encode:hover:not(:disabled) {
      border-color: transparent;
      background: var(--primary-hover);
    }

    .panel button:disabled {
      border-color: #e1eaf3;
      background: #edf3f9;
      color: #536b82;
      cursor: default;
    }
  `,
  toolbox: `
    .toolbox {
      position: fixed;
      right: 20px;
      bottom: 20px;
      width: max-content;
      color: var(--ink);
      font: 13px/1.55 var(--sans);
      pointer-events: auto;
    }

    .toolbox [hidden] {
      display: none !important;
    }

    .toolbox .orb {
      position: relative;
      z-index: 2;
      display: flex;
      min-height: 42px;
      align-items: center;
      gap: 8px;
      margin: 0;
      padding: 8px 13px;
      border: 1px solid transparent;
      border-radius: 10px;
      background: var(--primary);
      color: #fff;
      box-shadow: 0 4px 13px #173b6138;
      font-weight: 650;
      white-space: nowrap;
      touch-action: none;
      user-select: none;
      cursor: grab;
    }

    .toolbox .orb:hover,
    .toolbox .orb[aria-expanded='true'] {
      background: var(--primary-hover);
    }

    .toolbox .orb:active {
      cursor: grabbing;
    }

    .tool-icon {
      flex: 0 0 15px;
      width: 15px;
      height: 14px;
      border: 1.5px solid currentColor;
      border-radius: 3px;
      background: linear-gradient(currentColor, currentColor) 0 4px / 100% 1.5px no-repeat;
    }

    .toolbox .tools {
      position: fixed;
      z-index: 1;
      width: min(330px, calc(100vw - 24px));
      max-height: calc(100vh - 82px);
      overflow: auto;
      padding: 14px;
    }

    .toolbox h3 {
      margin: 0 0 3px;
      padding-inline: 3px;
      font-size: 16px;
      line-height: 1.4;
    }

    .toolbox p,
    .toolbox label,
    .toolbox .tool-entry small {
      color: var(--muted);
      font-size: 12px;
    }

    .toolbox p {
      margin: 7px 0;
      overflow-wrap: anywhere;
    }

    .toolbox .tool-list {
      overflow: hidden;
      margin-top: 10px;
      border: 1px solid var(--line);
      border-radius: 9px;
    }

    .toolbox .tool-entry {
      display: grid;
      grid-template-columns: minmax(0, 1fr) auto auto;
      width: 100%;
      min-height: 37px;
      align-items: center;
      gap: 9px;
      padding: 7px 10px;
      border: 0;
      border-radius: 0;
      text-align: left;
    }

    .toolbox .tool-entry + .tool-entry {
      border-top: 1px solid #e5edf5;
    }

    .toolbox .tool-entry:focus-visible {
      outline-offset: -3px;
    }

    .toolbox .tool-entry::after {
      content: '';
      width: 5px;
      height: 5px;
      margin-right: 3px;
      border: solid #66829d;
      border-width: 1.5px 1.5px 0 0;
      transform: rotate(45deg);
    }

    .toolbox .tool-entry strong {
      font-family: var(--mono);
      color: var(--primary);
    }

    .toolbox .tool-entry small {
      font-weight: 400;
      text-align: right;
    }

    .toolbox .editor-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding-bottom: 9px;
      border-bottom: 1px solid var(--line);
    }

    .toolbox .editor-head h3 {
      margin: 0;
      font-size: 15px;
    }

    .toolbox .editor-head .back {
      flex: none;
    }

    .toolbox label {
      display: block;
      margin: 10px 0;
    }

    .toolbox textarea,
    .toolbox input,
    .toolbox select {
      display: block;
      width: 100%;
      margin-top: 4px;
      padding: 8px 9px;
      border: 1px solid var(--line);
      border-radius: 7px;
      background: #f7fafd;
      color: var(--ink);
      font: 13px/1.55 var(--mono);
    }

    .toolbox textarea {
      min-height: 78px;
      resize: vertical;
    }

    .toolbox .output {
      background: #f0f6fc;
    }

    .toolbox .tool-editor button {
      min-height: 32px;
      padding: 5px 9px;
      font-size: 12px;
    }

    .toolbox button.random {
      margin-top: 6px;
    }

    .toolbox .hint {
      padding: 6px 9px;
      border-radius: 6px;
      background: #f0f6fc;
    }

    .toolbox .error:not(:empty) {
      padding: 6px 9px;
      border: 1px solid #ebc9c7;
      border-radius: 6px;
      background: #fff3f1;
      color: #8f3a37;
    }

    .toolbox .error:empty {
      display: none;
    }
  `,
});

module.exports = { ExamStyles };
