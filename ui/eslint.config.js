import js from '@eslint/js';
import { defineConfig } from 'eslint/config';
import reactHooks from 'eslint-plugin-react-hooks';
import tseslint from 'typescript-eslint';

// DEVELOPER_GUIDELINE.md §6, §8, §9 rules that ESLint can enforce.
const NESTED_AWAIT = {
  selector:
    'AwaitExpression > CallExpression > AwaitExpression, AwaitExpression > CallExpression > MemberExpression > AwaitExpression, AwaitExpression > MemberExpression > AwaitExpression',
  message: 'No nested await (§6): hoist the inner call into a named const.',
};
const RAW_HTML = {
  selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
  message: 'External data is rendered as text (§8).',
};

export default defineConfig(
  { ignores: ['dist', 'node_modules', '*.config.js', '*.config.ts'] },
  js.configs.recommended,
  tseslint.configs.recommended,
  reactHooks.configs.flat.recommended,
  {
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    rules: {
      curly: ['error', 'all'],
      'id-length': ['error', { min: 2, properties: 'never' }],
      'max-lines': ['error', { max: 300, skipBlankLines: true, skipComments: true }],
      'no-restricted-syntax': ['error', NESTED_AWAIT, RAW_HTML],
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_' }],
      '@typescript-eslint/naming-convention': [
        'error',
        {
          selector: ['variable', 'parameter'],
          types: ['boolean'],
          modifiers: [],
          format: ['PascalCase'],
          prefix: ['is', 'has'],
        },
        { selector: ['variable', 'parameter'], modifiers: ['destructured'], format: null },
        {
          selector: 'typeProperty',
          types: ['boolean'],
          format: ['PascalCase'],
          prefix: ['is', 'has'],
        },
      ],
    },
  },
);
