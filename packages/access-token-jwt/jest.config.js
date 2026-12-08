module.exports = {
  preset: 'ts-jest/presets/js-with-ts',
  reporters: [
    'default',
    [
      'jest-junit',
      {
        suiteName: 'access-token-jwt',
        outputDirectory: '../../test-results/access-token-jwt',
      },
    ],
  ],
  testEnvironment: 'node',
  collectCoverageFrom: ['src/*'],
  coverageThreshold: {
    global: {
      branches: 100,
      functions: 100,
      lines: 100,
      statements: 100,
    },
  },
  moduleNameMapper: {
    '^oauth2-bearer$': '<rootDir>/../oauth2-bearer/src/',
  },
  // jose 6 is ESM-only; let ts-jest transform it to CommonJS.
  transformIgnorePatterns: ['/node_modules/(?!jose/)'],
  transform: {
    '^.+\\.tsx?$': [
      'ts-jest',
      {
        tsconfig: {
          baseUrl: '.',
          target: 'ES2022',
          paths: {
            'oauth2-bearer': ['../oauth2-bearer/src'],
          },
        },
      },
    ],
  },
};
