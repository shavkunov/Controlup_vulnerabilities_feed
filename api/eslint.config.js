import js from '@eslint/js';
import { defineConfig } from 'eslint/config';
import tseslint from 'typescript-eslint';

// DEVELOPER_GUIDELINE.md §3, §5, §6 rules that ESLint can enforce; the rest is in .githooks/pre-commit.
const NESTED_AWAIT = {
  selector:
    'AwaitExpression > CallExpression > AwaitExpression, AwaitExpression > CallExpression > MemberExpression > AwaitExpression, AwaitExpression > MemberExpression > AwaitExpression',
  message: 'No nested await (§6): hoist the inner call into a named const.',
};
const SELECT_STAR = {
  selector: 'TemplateElement[value.raw=/SELECT\\s+\\*/i], Literal[value=/SELECT\\s+\\*/i]',
  message: 'No SELECT * (§5): name the columns.',
};
const SQL =
  '/\\b(SELECT\\s[\\s\\S]*\\sFROM|INSERT\\s+INTO|UPDATE\\s+\\w+\\s+SET|DELETE\\s+FROM)\\b/i';
const SQL_OUTSIDE_REPOSITORIES = {
  selector: `TemplateElement[value.raw=${SQL}], Literal[value=${SQL}]`,
  message: 'SQL lives in src/repositories (§3).',
};

export default defineConfig(
  { ignores: ['node_modules', 'eslint.config.js'] },
  js.configs.recommended,
  tseslint.configs.recommended,
  {
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    rules: {
      curly: ['error', 'all'],
      'id-length': ['error', { min: 2, properties: 'never' }],
      'max-lines': ['error', { max: 300, skipBlankLines: true, skipComments: true }],
      'no-restricted-syntax': ['error', NESTED_AWAIT, SELECT_STAR, SQL_OUTSIDE_REPOSITORIES],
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
  {
    files: ['src/repositories/**', 'test/**', 'scripts/**'],
    rules: { 'no-restricted-syntax': ['error', NESTED_AWAIT, SELECT_STAR] },
  },
);
