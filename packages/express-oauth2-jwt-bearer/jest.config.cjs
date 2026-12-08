module.exports = {
  preset: 'ts-jest/presets/js-with-ts',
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
  reporters: [
    'default',
    [
      'jest-junit',
      {
        suiteName: 'express-oauth2-jwt-bearer',
        outputDirectory: '../../test-results/express-oauth2-jwt-bearer',
      },
    ],
  ],
  moduleNameMapper: {
    '^oauth2-bearer$': '<rootDir>/../oauth2-bearer/src/',
    '^access-token-jwt$': '<rootDir>/../access-token-jwt/src/',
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
            'access-token-jwt': ['../access-token-jwt/src'],
          },
          useUnknownInCatchVariables: false,
        },
      },
    ],
  },
};
