const fs = require('fs');
const os = require('os');
const path = require('path');

const OpenApiContractValidator = require('../lib/OpenApiContractValidator');
const TestHelpers = require('../lib/TestHelpers');

const SPEC_PATH = path.join(__dirname, '../../openapi.yaml');
const TTS_ENABLED = process.env.BABBEL_TEST_TTS_ENABLED === 'true';

describe('OpenAPI Contract', () => {
  let validator;
  let ctx;
  const scenarios = createScenarios();

  beforeAll(async () => {
    validator = await OpenApiContractValidator.fromFile(SPEC_PATH);
    ctx = await createContractContext();
  });

  test('when contract suite is loaded, then every OpenAPI operation is covered', () => {
    const documentedOperations = validator.getOperationKeys();
    const coveredOperations = [...new Set(scenarios.map(s => validator.operationKey(s.method, s.operationPath)))].sort();

    expect(coveredOperations).toEqual(documentedOperations);
  });

  test.each(scenarios.map(scenario => [scenario.name, scenario]))(
    'when calling %s, then response matches OpenAPI',
    async (_name, scenario) => {
      await scenario.run();
    }
  );

  function createScenarios() {
    return [
      rawScenario('GET', '/health', () => `${global.api.apiBase}/health`),
      rawScenario(
        'GET',
        '/public/stations/{id}/bulletin.wav',
        () => `${global.api.apiBase}/public/stations/${ctx.station.id}/bulletin.wav?key=${TestHelpers.AUTOMATION_KEY}&max_age=3600`,
        { responseType: 'arraybuffer' }
      ),
      apiScenario('GET', '/api/v1/auth/config', '/auth/config'),
      apiScenario('POST', '/api/v1/sessions', '/sessions', { username: 'admin', password: 'admin' }),
      // The default test environment has no OIDC provider, so starting OAuth
      // returns the documented not-found response instead of redirecting.
      rawScenario('POST', '/api/v1/auth/oauth', () => `${global.api.apiUrl}/auth/oauth`, { maxRedirects: 0 }, 404),
      // Disabled OAuth callbacks return the same not-found response as starts.
      rawScenario(
        'GET',
        '/api/v1/auth/oauth/callback',
        () => `${global.api.apiUrl}/auth/oauth/callback?state=contract&code=contract`,
        { maxRedirects: 0 },
        404
      ),
      apiScenario('GET', '/api/v1/sessions/current', '/sessions/current'),
      sparseListScenario('GET', '/api/v1/audit-events', '/audit-events', ['id', 'action']),
      scenario('DELETE', '/api/v1/sessions/current', async () => {
          const response = await apiCall('DELETE', '/api/v1/sessions/current', '/sessions/current');
          const loginResponse = await global.api.apiLogin();
          expect(loginResponse.status).toBe(201);
          return response;
        }),
      sparseListScenario('GET', '/api/v1/stations', '/stations', ['id', 'name']),
      scenario('GET', '/api/v1/stations/{id}', async () => {
          // id=0 violates the documented minimum, so the contract validator
          // itself must reject it as an invalid request...
          expect(() => validator.validateRequestParameters({
            method: 'GET',
            operationPath: '/api/v1/stations/{id}',
            pathParams: { id: '0' }
          })).toThrow(/path parameter id does not match schema/);

          // ...and the server must answer it with the documented 422 problem.
          const response = await global.api.apiCall('GET', '/stations/0');
          validator.validateResponse({ method: 'GET', operationPath: '/api/v1/stations/{id}', response });
          expect(response.status).toBe(422);
          expect(response.data.type).toBe('https://babbel.api/problems/validation-error');
          expect(response.data.errors).toEqual([expect.objectContaining({ field: 'id', code: 'out_of_range' })]);
          return response;
        }, 'GET /api/v1/stations/{id} invalid id'),
      scenario('GET', '/api/v1/stations', async () => {
          // limit=0 violates the documented minimum, so the contract validator
          // itself must reject it as an invalid request...
          expect(() => validator.validateRequestParameters({
            method: 'GET',
            operationPath: '/api/v1/stations',
            query: { limit: '0' }
          })).toThrow(/query parameter limit does not match schema/);

          // ...and the server must answer it with the documented 422 problem.
          const response = await global.api.apiCall('GET', '/stations?limit=0');
          validator.validateResponse({ method: 'GET', operationPath: '/api/v1/stations', response });
          expect(response.status).toBe(422);
          expect(response.data.type).toBe('https://babbel.api/problems/validation-error');
          expect(response.data.errors[0].field).toBe('limit');
          return response;
        }, 'GET /api/v1/stations invalid limit'),
      scenario('GET', '/api/v1/voices', async () => {
          const response = await global.api.apiCall('GET', '/voices?sort=bogus_field:asc');
          validator.validateResponse({ method: 'GET', operationPath: '/api/v1/voices', response });
          expect(response.status).toBe(422);
          expect(response.data.type).toBe('https://babbel.api/problems/validation-error');
          return response;
        }, 'GET /api/v1/voices invalid sort field'),
      scenario('GET', '/api/v1/stories', async () => {
          const response = await global.api.apiCall('GET', '/stories?filter[bogus_field]=x');
          validator.validateResponse({ method: 'GET', operationPath: '/api/v1/stories', response });
          expect(response.status).toBe(422);
          expect(response.data.type).toBe('https://babbel.api/problems/validation-error');
          return response;
        }, 'GET /api/v1/stories invalid filter field'),
      scenario('GET', '/api/v1/users', async () => {
          // A viewer may not read users; the response must match the documented
          // insufficient-permissions problem type.
          const viewer = userBody('forbidden');
          const createResponse = await global.api.apiCall('POST', '/users', viewer);
          expect(createResponse.status).toBe(201);
          global.resources.track('users', createResponse.data.id);

          // The viewer login swaps the shared session, so it must run inside
          // the try: the finally has to restore the admin session even when
          // the login itself fails.
          try {
            const viewerLogin = await global.api.apiLogin(viewer.username, viewer.password);
            expect(viewerLogin.status).toBe(201);

            const response = await global.api.apiCall('GET', '/users');
            validator.validateResponse({ method: 'GET', operationPath: '/api/v1/users', response });
            expect(response.status).toBe(403);
            expect(response.data.type).toBe('https://babbel.api/problems/insufficient-permissions');
            return response;
          } finally {
            const adminLogin = await global.api.apiLogin();
            expect(adminLogin.status).toBe(201);
          }
        }, 'GET /api/v1/users forbidden for viewer'),
      scenario('POST', '/api/v1/stations', async () => {
          const response = await apiCall('POST', '/api/v1/stations', '/stations', {
            name: ctx.station.name
          });
          expect(response.status).toBe(409);
          expect(response.data.type).toBe('https://babbel.api/problems/station.duplicate');
          expect(response.data.code).toBe('station.duplicate');
          return response;
        }, 'POST /api/v1/stations duplicate name'),
      trackedApiScenario('POST', '/api/v1/stations', '/stations', () => ({ name: uniqueName('Contract Created Station') }), 'stations'),
      apiScenario('GET', '/api/v1/stations/{id}', () => `/stations/${ctx.station.id}`),
      apiScenario('PUT', '/api/v1/stations/{id}', () => `/stations/${ctx.station.id}`, () => ({ name: uniqueName('Contract Updated Station') })),
      apiScenario('GET', '/api/v1/stations/{id}/format', () => `/stations/${ctx.station.id}/format`),
      scenario('PUT', '/api/v1/stations/{id}/format', async () => {
          const station = await global.helpers.createStation(global.resources, 'Contract Format Station');
          const endpoint = `/stations/${station.id}/format`;
          const format = {
            version: 1,
            elements: [{ id: 's1', type: 'story' }, { id: 'pause', type: 'gap', duration: 0.5 }, { id: 's2', type: 'story' }]
          };
          const response = await apiCall('PUT', '/api/v1/stations/{id}/format', endpoint, format);
          expect(response.status).toBe(200);
          expect(response.data).toEqual({ format });

          // A required station asset the station lacks is named by its path.
          const missing = await apiCall('PUT', '/api/v1/stations/{id}/format', endpoint, {
            version: 1,
            elements: [{ id: 'opener', type: 'sound', scope: 'station', slot: 'opener' }, { id: 's1', type: 'story' }]
          });
          expect(missing.status).toBe(422);
          expect(missing.data.errors).toEqual([expect.objectContaining({ field: 'elements[0].slot', code: 'not_found' })]);
          return response;
        }),
      apiScenario('GET', '/api/v1/stations/{id}/voice-roster', () => `/stations/${ctx.station.id}/voice-roster`),
      scenario('PUT', '/api/v1/stations/{id}/voice-roster', async () => {
          const endpoint = `/stations/${ctx.station.id}/voice-roster`;
          // A rostered station-voice cannot be deleted, so cleanup needs an
          // empty roster, also when an assertion fails.
          try {
            const response = await apiCall('PUT', '/api/v1/stations/{id}/voice-roster', endpoint, {
              weekdays: [{ weekday: 1, voice_id: ctx.voice.id }]
            });
            expect(response.status).toBe(200);
            expect(response.data.weekdays).toEqual([{ weekday: 1, voice_id: ctx.voice.id, voice_name: expect.any(String) }]);
            return response;
          } finally {
            expect((await apiCall('PUT', '/api/v1/stations/{id}/voice-roster', endpoint, { weekdays: [] })).status).toBe(200);
          }
        }),
      scenario('DELETE', '/api/v1/stations/{id}', async () => {
          const station = await global.helpers.createStation(global.resources, 'Contract Delete Station');
          const response = await apiCall('DELETE', '/api/v1/stations/{id}', `/stations/${station.id}`);
          global.resources.untrack('stations', station.id);
          return response;
        }),
      sparseListScenario('GET', '/api/v1/voices', '/voices', ['id', 'name']),
      trackedApiScenario('POST', '/api/v1/voices', '/voices', () => ({ name: uniqueName('Contract Created Voice') }), 'voices'),
      apiScenario('GET', '/api/v1/voices/{id}', () => `/voices/${ctx.voice.id}`),
      apiScenario('PUT', '/api/v1/voices/{id}', () => `/voices/${ctx.voice.id}`, () => ({ name: uniqueName('Contract Updated Voice') })),
      scenario('DELETE', '/api/v1/voices/{id}', async () => {
          const voice = await global.helpers.createVoice(global.resources, 'Contract Delete Voice');
          const response = await apiCall('DELETE', '/api/v1/voices/{id}', `/voices/${voice.id}`);
          global.resources.untrack('voices', voice.id);
          return response;
        }),
      sparseListScenario('GET', '/api/v1/stories', '/stories', ['id', 'title', 'status']),
      trackedApiScenario('POST', '/api/v1/stories', '/stories', () => storyBody('Contract Created Story'), 'stories'),
      scenario('POST', '/api/v1/stories', async () => {
          const body = { ...storyBody('Contract External Story'), external_id: uniqueName('contract') };
          const created = await apiCall('POST', '/api/v1/stories', '/stories', body);
          expect(created.status).toBe(201);
          global.resources.track('stories', created.data.id);
          const response = await apiCall('POST', '/api/v1/stories', '/stories', body);
          expect(response.status).toBe(409);
          expect(response.data.code).toBe('story.duplicate');
          return response;
        }, 'POST /api/v1/stories duplicate external_id'),
      rawScenario('GET', '/api/v1/stories/{id}/audio', () => `${global.api.apiUrl}/stories/${ctx.story.id}/audio`, { responseType: 'arraybuffer' }),
      byteRangeScenario(
        '/api/v1/stories/{id}/audio',
        () => `${global.api.apiUrl}/stories/${ctx.story.id}/audio`,
        response => expect(response.headers['accept-ranges']).toBe('bytes')
      ),
      scenario('GET', '/api/v1/stories/{id}/audio', async () => {
          const response = await rawCall(
            'GET',
            '/api/v1/stories/{id}/audio',
            `${global.api.apiUrl}/stories/${ctx.story.id}/audio`,
            { responseType: 'arraybuffer', headers: { Range: 'bytes=99999999999-' } }
          );
          expect(response.status).toBe(416);
          expect(response.headers['content-range']).toMatch(/^bytes \*\//);
          return response;
        }, 'GET /api/v1/stories/{id}/audio unsatisfiable range'),
      scenario('GET', '/api/v1/stories/{id}/audio', async () => {
          const response = await rawCall(
            'GET',
            '/api/v1/stories/{id}/audio',
            `${global.api.apiUrl}/stories/${ctx.story.id}/audio`,
            { responseType: 'arraybuffer', headers: { Range: 'bytes=0-9,20-29' } }
          );
          expect(response.status).toBe(206);
          expect(response.headers['content-type']).toMatch(/^multipart\/byteranges/);
          return response;
        }, 'GET /api/v1/stories/{id}/audio multi-range'),
      scenario('GET', '/api/v1/stories/{id}/audio', async () => {
          const response = await rawCall(
            'GET',
            '/api/v1/stories/{id}/audio',
            `${global.api.apiUrl}/stories/${ctx.story.id}/audio`,
            { responseType: 'arraybuffer', headers: { 'If-Modified-Since': new Date(Date.now() + 60 * 60 * 1000).toUTCString() } }
          );
          expect(response.status).toBe(304);
          return response;
        }, 'GET /api/v1/stories/{id}/audio conditional request'),
      uploadScenario('/api/v1/stories/{id}/audio', () => `/stories/${ctx.story.id}/audio`, 'audio', { audio: 'contract.wav' }),
      scenario('POST', '/api/v1/stories/{id}/audio', async () => {
          const oversizedPath = createOversizedWavFixture();
          try {
            const response = await global.api.uploadFile(`/stories/${ctx.story.id}/audio`, {}, oversizedPath, 'audio');
            validator.validateResponse({ method: 'POST', operationPath: '/api/v1/stories/{id}/audio', response });
            expect(response.status).toBe(413);
            expect(response.data.type).toBe('https://babbel.api/problems/payload-too-large');
            return response;
          } finally {
            cleanupFile(oversizedPath);
          }
        }, 'POST /api/v1/stories/{id}/audio oversized upload'),
      apiScenario('GET', '/api/v1/stories/{id}/recordings', () => `/stories/${ctx.story.id}/recordings`),
      // The story audio is the recording of the story's own voice.
      rawScenario('GET', '/api/v1/stories/{id}/recordings/{voice_id}/audio',
        () => `${global.api.apiUrl}/stories/${ctx.story.id}/recordings/${ctx.voice.id}/audio`, { responseType: 'arraybuffer' }),
      scenario('POST', '/api/v1/stories/{id}/recordings/{voice_id}', async () => {
          const voice = await global.helpers.createVoice(global.resources, 'Contract Recording Voice');
          const response = await uploadCall('/api/v1/stories/{id}/recordings/{voice_id}',
            `/stories/${ctx.story.id}/recordings/${voice.id}`, 'audio', { audio: 'contract.wav' });
          expect(response.status).toBe(201);
          expect(response.headers.etag).toBe(`"${response.data.revision}"`);
          return response;
        }),
      scenario('DELETE', '/api/v1/stories/{id}/recordings/{voice_id}', async () => {
          const voice = await global.helpers.createVoice(global.resources, 'Contract Deleted Recording Voice');
          const uploaded = await uploadFixture(`/stories/${ctx.story.id}/recordings/${voice.id}`, 'audio');
          const response = await apiCall('DELETE', '/api/v1/stories/{id}/recordings/{voice_id}', `/stories/${ctx.story.id}/recordings/${voice.id}`);
          expect(response.status).toBe(200);
          expect(response.data.revision).toBe(uploaded.data.revision + 1);
          expect(response.headers.etag).toBe(`"${response.data.revision}"`);
          return response;
        }),
      // The preceding upload leaves the contract story with audio. Enabled TTS
      // therefore reaches story.audio_exists; disabled TTS rejects earlier.
      scenario('POST', '/api/v1/stories/{id}/tts', async () => {
          const response = await apiCall(
            'POST',
            '/api/v1/stories/{id}/tts',
            `/stories/${ctx.story.id}/tts`
          );
          expect(response.status).toBe(TTS_ENABLED ? 409 : 501);
          expect(response.data.code).toBe(TTS_ENABLED ? 'story.audio_exists' : 'tts.not_configured');
          return response;
        }),
      apiScenario('GET', '/api/v1/settings/tts', '/settings/tts'),
      scenario('PATCH', '/api/v1/settings/tts', async () => {
          const current = await global.api.apiCall('GET', '/settings/tts');
          expect(current.status).toBe(200);
          return apiCall('PATCH', '/api/v1/settings/tts', '/settings/tts', {
            stability: current.data.stability
          });
        }),
      apiScenario('GET', '/api/v1/settings/tts/pronunciations', '/settings/tts/pronunciations'),
      apiScenario('PUT', '/api/v1/settings/tts/pronunciations', '/settings/tts/pronunciations', { rules: [] }),
      apiScenario('GET', '/api/v1/stories/{id}', () => `/stories/${ctx.story.id}`),
      apiScenario('PUT', '/api/v1/stories/{id}', () => `/stories/${ctx.story.id}`, () => ({
          title: uniqueName('Contract Updated Story'),
          text: 'Updated contract story body.',
          status: 'active'
        })),
      scenario('DELETE', '/api/v1/stories/{id}', async () => {
          const story = await global.helpers.createStory(global.resources, storyBody('Contract Delete Story'));
          return apiCall('DELETE', '/api/v1/stories/{id}', `/stories/${story.id}`);
        }),
      apiScenario('PATCH', '/api/v1/stories/{id}', () => `/stories/${ctx.story.id}`, { status: 'active' }),
      scenario('PATCH', '/api/v1/stories/{id}', async () => {
          const response = await apiCall('PATCH', '/api/v1/stories/{id}', `/stories/${ctx.story.id}`, { deleted_at: '', delete_event_id: 1 });
          expect(response.status).toBe(200);
          return response;
        }, 'PATCH /api/v1/stories/{id} conditional restore of a live story'),
      scenario('PUT', '/api/v1/stories/{id}', async () => {
          const story = await global.helpers.createStory(global.resources, storyBody('Contract Deleted Story'));
          expect((await global.api.apiCall('DELETE', `/stories/${story.id}`)).status).toBe(204);
          const response = await apiCall('PUT', '/api/v1/stories/{id}', `/stories/${story.id}`, { title: 'Changed' });
          expect(response.status).toBe(410);
          return response;
        }, 'PUT /api/v1/stories/{id} deleted story'),
      sparseListScenario('GET', '/api/v1/stories/{id}/bulletins', () => `/stories/${ctx.story.id}/bulletins`, ['id', 'filename', 'created_at']),
      sparseListScenario('GET', '/api/v1/users', '/users', ['id', 'username', 'role']),
      trackedApiScenario('POST', '/api/v1/users', '/users', () => userBody('created'), 'users'),
      apiScenario('GET', '/api/v1/users/{id}', () => `/users/${ctx.user.id}`),
      apiScenario('PUT', '/api/v1/users/{id}', () => `/users/${ctx.user.id}`, {
          full_name: 'Contract Updated User',
          role: 'editor'
        }),
      onlyNullUpdateScenario(
        '/api/v1/users/{id}',
        () => `/users/${ctx.user.id}`,
        { email: null, suspended: null }
      ),
      scenario('DELETE', '/api/v1/users/{id}', async () => {
          const createResponse = await global.api.apiCall('POST', '/users', userBody('delete'));
          expect(createResponse.status).toBe(201);
          return apiCall('DELETE', '/api/v1/users/{id}', `/users/${createResponse.data.id}`);
        }),
      apiScenario('PATCH', '/api/v1/users/{id}', () => `/users/${ctx.user.id}`, { action: 'suspend' }),
      sparseListScenario('GET', '/api/v1/bulletins', '/bulletins?filter[file_purged_at][null]=true', ['id', 'station_id', 'created_at']),
      apiScenario('GET', '/api/v1/bulletins/{id}', () => `/bulletins/${ctx.bulletin.id}`),
      sparseListScenario('GET', '/api/v1/stations/{id}/bulletins', () => `/stations/${ctx.station.id}/bulletins`, ['id', 'station_id', 'created_at']),
      scenario('GET', '/api/v1/stations/{id}/bulletins/latest', async () => {
          const response = await apiCall(
            'GET',
            '/api/v1/stations/{id}/bulletins/latest',
            `/stations/${ctx.station.id}/bulletins/latest`
          );
          expect(response.status).toBe(200);
          expect(response.data).not.toHaveProperty('data');
          expect(response.data.id).toBeGreaterThanOrEqual(ctx.bulletin.id);
          return response;
        }),
      scenario('POST', '/api/v1/stations/{id}/bulletins', async () => {
          const response = await apiCall(
            'POST',
            '/api/v1/stations/{id}/bulletins',
            `/stations/${ctx.station.id}/bulletins`
          );
          expect(response.status).toBe(202);
          expect(response.headers.location).toBe(`/api/v1/bulletin-jobs/${response.data.id}`);
          return response;
        }),
      scenario('GET', '/api/v1/bulletin-jobs/{id}', async () => {
          const accepted = await apiCall(
            'POST',
            '/api/v1/stations/{id}/bulletins',
            `/stations/${ctx.station.id}/bulletins`
          );
          expect(accepted.status).toBe(202);
          const job = (await global.helpers.waitForBulletinJob(accepted.data.id)).data;
          expect(job.status).toBe('succeeded');
          return apiCall('GET', '/api/v1/bulletin-jobs/{id}', `/bulletin-jobs/${job.id}`);
        }),
      scenario('POST', '/api/v1/stations/{id}/bulletins', async () => {
          const station = await global.helpers.createStation(global.resources, 'Contract Empty Station');
          const response = await apiCall('POST', '/api/v1/stations/{id}/bulletins', `/stations/${station.id}/bulletins`);
          expect(response.status).toBe(202);
          await global.helpers.waitForBulletinJob(response.data.id);
          // apiCall validates the failed job against the OpenAPI schema.
          const job = await apiCall('GET', '/api/v1/bulletin-jobs/{id}', `/bulletin-jobs/${response.data.id}`);
          expect(job.data.status).toBe('failed');
          expect(job.data.error_code).toBe('bulletin.no_stories');
          return response;
        }, 'POST /api/v1/stations/{id}/bulletins without stories'),
      onlyNullUpdateScenario(
        '/api/v1/stories/{id}',
        () => `/stories/${ctx.story.id}`,
        { title: null, text: null }
      ),
      rawScenario('GET', '/api/v1/bulletins/{id}/audio', () => `${global.api.apiUrl}/bulletins/${ctx.bulletin.id}/audio`, { responseType: 'arraybuffer' }),
      byteRangeScenario('/api/v1/bulletins/{id}/audio', () => `${global.api.apiUrl}/bulletins/${ctx.bulletin.id}/audio`),
      apiScenario('GET', '/api/v1/bulletins/{id}/stories', () => `/bulletins/${ctx.bulletin.id}/stories`),
      sparseListScenario('GET', '/api/v1/station-voices', '/station-voices', ['id', 'station_name', 'voice_name', 'created_at']),
      scenario('POST', '/api/v1/station-voices', async () => {
          const station = await global.helpers.createStation(global.resources, 'Contract SV Post Station');
          const voice = await global.helpers.createVoice(global.resources, 'Contract SV Post Voice');

          const response = await apiCall('POST', '/api/v1/station-voices', '/station-voices', {
            station_id: station.id,
            voice_id: voice.id
          });
          global.resources.track('stationVoices', response.data.id);
          return response;
        }),
      apiScenario('GET', '/api/v1/station-voices/{id}', () => `/station-voices/${ctx.stationVoice.id}`),
      scenario('DELETE', '/api/v1/station-voices/{id}', async () => {
          const station = await global.helpers.createStation(global.resources, 'Contract SV Delete Station');
          const stationVoice = await global.helpers.createStationVoice(global.resources, station.id, ctx.voice.id);
          const endpoint = `/station-voices/${stationVoice.id}`;
          for (const slot of ['intro', 'jingle']) {
            const uploaded = await uploadCall('/api/v1/station-voices/{id}/assets/{slot}', `${endpoint}/assets/${slot}`,
              'audio', { audio: 'contract.wav', kind: 'speech' }, { kind: 'speech' });
            expect(uploaded.status).toBe(201);
          }

          // Unnamed audio refuses the unlink and keeps the named slot; a gone slot is skipped.
          for (const query of ['', '?assets=intro', '?assets=gone']) {
            const blocked = await apiCall('DELETE', '/api/v1/station-voices/{id}', endpoint + query);
            expect([blocked.status, blocked.data.code]).toEqual([409, 'stationvoice.has_dependencies']);
          }
          expect((await global.api.apiCall('GET', `${endpoint}/assets/intro`)).status).toBe(200);
          expect((await global.api.apiCall('DELETE', `${endpoint}?assets=intro,`)).status).toBe(422);

          const response = await apiCall('DELETE', '/api/v1/station-voices/{id}', `${endpoint}?assets=gone,intro,jingle`);
          expect(response.status).toBe(204);
          expect((await global.api.apiCall('GET', endpoint)).status).toBe(404);
          global.resources.untrack('stationVoices', stationVoice.id);
          return response;
        }),
      ...assetScenarios('/api/v1/stations/{id}/assets', () => `/stations/${ctx.station.id}`),
      ...assetScenarios('/api/v1/station-voices/{id}/assets', () => `/station-voices/${ctx.stationVoice.id}`)
    ];
  }

  function scenario(method, operationPath, run, name = `${method} ${operationPath}`) {
    return { name, method, operationPath, run };
  }

  function resolve(value) {
    return typeof value === 'function' ? value() : value;
  }

  function apiScenario(method, operationPath, endpoint, body, options, expectedStatus = method === 'POST' ? 201 : 200) {
    return scenario(method, operationPath, async () => {
      const response = await apiCall(method, operationPath, resolve(endpoint), resolve(body), resolve(options) || {});
      expect(response.status).toBe(expectedStatus);
      return response;
    });
  }

  function trackedApiScenario(method, operationPath, endpoint, body, resourceType) {
    return scenario(method, operationPath, async () => {
      const response = await apiCall(method, operationPath, resolve(endpoint), resolve(body));
      expect(response.status).toBe(201);
      expect(response.data.id).toEqual(expect.any(Number));
      global.resources.track(resourceType, response.data.id);
      return response;
    });
  }

  function rawScenario(method, operationPath, url, options, expectedStatus = 200) {
    return scenario(method, operationPath, async () => {
      const response = await rawCall(method, operationPath, resolve(url), resolve(options) || {});
      expect(response.status).toBe(expectedStatus);
      return response;
    });
  }

  function uploadScenario(operationPath, endpoint, fileFieldName, requestBody) {
    return scenario('POST', operationPath, async () => {
      const response = await uploadCall(operationPath, resolve(endpoint), fileFieldName, requestBody);
      expect(response.status).toBe(201);
      return response;
    });
  }

  // assetScenarios covers the asset routes under base for the owner at
  // owner(). Each scenario first uploads the slot it reads or deletes.
  function assetScenarios(base, owner) {
    const slot = 'contract_sound';
    const upload = async () => {
      const response = await uploadCall(`${base}/{slot}`, `${owner()}/assets/${slot}`, 'audio',
        { audio: 'contract.wav', kind: 'sound' }, { kind: 'sound' });
      expect([200, 201]).toContain(response.status);
      return response;
    };
    const uploaded = (method, operationPath, call) => scenario(method, operationPath, async () => {
      await upload();
      const response = await call();
      expect(response.status).toBe(method === 'DELETE' ? 204 : 200);
      return response;
    });
    return [
      scenario('POST', `${base}/{slot}`, upload),
      uploaded('GET', base, () => apiCall('GET', base, `${owner()}/assets`)),
      uploaded('GET', `${base}/{slot}`, () => apiCall('GET', `${base}/{slot}`, `${owner()}/assets/${slot}`)),
      uploaded('GET', `${base}/{slot}/audio`, () => rawCall('GET', `${base}/{slot}/audio`,
        `${global.api.apiUrl}${owner()}/assets/${slot}/audio`, { responseType: 'arraybuffer' })),
      uploaded('DELETE', `${base}/{slot}`, () => apiCall('DELETE', `${base}/{slot}`, `${owner()}/assets/${slot}`))
    ];
  }

  function byteRangeScenario(operationPath, url, extraAssertions) {
    return scenario('GET', operationPath, async () => {
      const response = await rawCall('GET', operationPath, resolve(url), {
        responseType: 'arraybuffer',
        headers: { Range: 'bytes=0-99' }
      });
      expect(response.status).toBe(206);
      expect(response.headers['content-range']).toMatch(/^bytes 0-99\//);
      if (extraAssertions) {
        extraAssertions(response);
      }
      return response;
    }, `GET ${operationPath} byte range`);
  }

  // An update body whose provided values are all null must be rejected both by
  // the spec (validateRequest throws) and by the server with the documented
  // problem response.
  function onlyNullUpdateScenario(operationPath, endpoint, onlyNullBody) {
    return scenario('PUT', operationPath, async () => {
      expect(() => validator.validateRequest({
        method: 'PUT',
        operationPath,
        body: onlyNullBody
      })).toThrow(/does not match schema/);

      const response = await global.api.apiCall('PUT', resolve(endpoint), onlyNullBody);
      validator.validateResponse({ method: 'PUT', operationPath, response });
      expect(response.status).toBe(422);
      expect(response.data.type).toBe('https://babbel.api/problems/validation-error');
      return response;
    }, `PUT ${operationPath} only-null update`);
  }

  // Runs the full (schema-validated) list call first, then re-runs the same
  // query with sparse fieldsets. The sparse response is checked for exact key
  // selection but not schema-validated: sparse responses intentionally omit
  // fields the resource schemas mark as required.
  function sparseListScenario(method, operationPath, endpoint, fields) {
    return scenario(method, operationPath, async () => {
      const response = await apiCall(method, operationPath, resolve(endpoint));
      expect(response.status).toBe(200);

      const resolvedEndpoint = resolve(endpoint);
      const separator = resolvedEndpoint.includes('?') ? '&' : '?';
      const sparseResponse = await global.api.apiCall(
        method,
        `${resolvedEndpoint}${separator}fields=${fields.join(',')}`
      );
      expect(sparseResponse.status).toBe(200);
      expectSparseListFields(sparseResponse, fields);

      return response;
    });
  }

  async function apiCall(method, operationPath, endpoint, body = undefined, options = {}) {
    if (body !== undefined) {
      validator.validateRequest({ method, operationPath, body });
    }
    validator.validateRequestParameters({
      method,
      operationPath,
      pathParams: pathParamsFromEndpoint(operationPath, endpoint),
      query: queryParamsFromEndpoint(endpoint),
      headers: options.headers || {}
    });

    const response = await global.api.apiCall(method, endpoint, body, options);
    validator.validateResponse({ method, operationPath, response });
    return response;
  }

  // Works for both relative endpoints ('/stations?limit=5') and full URLs.
  function queryParamsFromEndpoint(endpoint) {
    return Object.fromEntries(new URL(endpoint, 'http://placeholder').searchParams);
  }

  // Extracts path parameter values by aligning the operation template with the
  // called endpoint from the right, so prefixes like /api/v1 or a full base
  // URL path do not need to match. Literal segments covered by the endpoint
  // must match, so a scenario wired to the wrong operation fails loudly
  // instead of validating no parameters at all.
  function pathParamsFromEndpoint(operationPath, endpoint) {
    const templateSegments = operationPath.split('/').filter(Boolean);
    const endpointSegments = endpoint.split('?')[0].split('/').filter(Boolean);
    const offset = endpointSegments.length - templateSegments.length;

    const params = {};
    templateSegments.forEach((segment, index) => {
      const match = segment.match(/^\{(.+)\}$/);
      const value = endpointSegments[index + offset];
      if (match) {
        if (value !== undefined) {
          params[match[1]] = value;
        }
      } else if (index + offset >= 0 && value !== segment) {
        throw new Error(`endpoint ${endpoint} does not match operation path ${operationPath}`);
      }
    });
    return params;
  }

  async function rawCall(method, operationPath, url, options = {}) {
    validator.validateRequestParameters({
      method,
      operationPath,
      pathParams: pathParamsFromEndpoint(operationPath, new URL(url).pathname),
      query: queryParamsFromEndpoint(url),
      headers: options.headers || {}
    });

    const response = await global.api.http({
      method: method.toLowerCase(),
      url,
      validateStatus: () => true,
      ...options
    });

    const normalized = {
      status: response.status,
      data: response.data,
      headers: response.headers
    };
    validator.validateResponse({ method, operationPath, response: normalized });
    return normalized;
  }

  async function uploadCall(operationPath, endpoint, fileFieldName, requestBody, formFields = {}) {
    validator.validateRequest({
      method: 'POST',
      operationPath,
      body: requestBody,
      mediaType: 'multipart/form-data'
    });
    validator.validateRequestParameters({
      method: 'POST',
      operationPath,
      pathParams: pathParamsFromEndpoint(operationPath, endpoint),
      query: queryParamsFromEndpoint(endpoint)
    });

    const audioPath = createWavFixture();
    try {
      const response = await global.api.uploadFile(endpoint, formFields, audioPath, fileFieldName);
      validator.validateResponse({ method: 'POST', operationPath, response });
      return response;
    } finally {
      cleanupFile(audioPath);
    }
  }

  function expectSparseListFields(response, fields) {
    const rows = response.data?.data || [];
    expect(rows.length).toBeGreaterThan(0);

    const expected = [...fields].sort();
    for (const row of rows) {
      expect(Object.keys(row).sort()).toEqual(expected);
    }
  }
});

async function createContractContext() {
  const station = await global.helpers.createStation(global.resources, 'Contract Station');
  const voice = await global.helpers.createVoice(global.resources, 'Contract Voice');

  const stationVoice = await global.helpers.createStationVoice(global.resources, station.id, voice.id);

  const story = await global.helpers.createStory(global.resources, storyBody('Contract Story', voice.id));
  await uploadFixture(`/stories/${story.id}/audio`, 'audio');

  const bulletinResponse = await global.helpers.generateBulletin(station.id);
  expect(bulletinResponse.status).toBe(200);

  const userResponse = await global.api.apiCall('POST', '/users', userBody('base'));
  expect(userResponse.status).toBe(201);
  global.resources.track('users', userResponse.data.id);

  return {
    station,
    voice,
    stationVoice,
    story,
    bulletin: bulletinResponse.data,
    user: { id: userResponse.data.id }
  };
}

async function uploadFixture(endpoint, fileFieldName) {
  const audioPath = createWavFixture();
  try {
    const response = await global.api.uploadFile(endpoint, {}, audioPath, fileFieldName);
    expect(response.status).toBe(201);
    return response;
  } finally {
    cleanupFile(audioPath);
  }
}

function storyBody(prefix, voiceId = null) {
  const now = new Date();
  const startDate = now.toISOString().split('T')[0];
  const endDate = new Date(now.getTime() + 14 * 24 * 60 * 60 * 1000).toISOString().split('T')[0];

  return {
    title: uniqueName(prefix),
    text: 'Contract validation story content.',
    voice_id: voiceId,
    status: 'active',
    start_date: startDate,
    end_date: endDate,
    weekdays: 127,
    is_breaking: false
  };
}

function userBody(suffix) {
  return {
    username: `contract${suffix}${Date.now()}${process.pid}`.replace(/[^a-zA-Z0-9]/g, ''),
    full_name: `Contract ${suffix} User`,
    password: 'ContractPass123!',
    role: 'viewer'
  };
}

function uniqueName(prefix) {
  return `${prefix} ${Date.now()} ${process.pid} ${Math.random().toString(36).slice(2, 8)}`;
}

function createWavFixture() {
  const filePath = path.join(os.tmpdir(), `babbel-contract-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}.wav`);
  fs.writeFileSync(filePath, wavBuffer());
  return filePath;
}

// Creates a file just over the documented 100 MB upload limit. The content is
// irrelevant (the server rejects the upload on size before any processing), so
// a sparse file avoids allocating and writing 100 MB of zeroes.
function createOversizedWavFixture() {
  const filePath = path.join(os.tmpdir(), `babbel-contract-oversized-${process.pid}-${Date.now()}.wav`);
  const oversizedBytes = 100 * 1024 * 1024 + 1024;
  const fd = fs.openSync(filePath, 'w');
  try {
    fs.ftruncateSync(fd, oversizedBytes);
  } finally {
    fs.closeSync(fd);
  }
  return filePath;
}

function cleanupFile(filePath) {
  try {
    fs.unlinkSync(filePath);
  } catch (error) {
    if (error.code !== 'ENOENT') {
      throw error;
    }
  }
}

function wavBuffer() {
  const sampleRate = 44100;
  const durationSeconds = 1;
  const channelCount = 1;
  const bytesPerSample = 2;
  const sampleCount = sampleRate * durationSeconds;
  const dataSize = sampleCount * channelCount * bytesPerSample;
  const buffer = Buffer.alloc(44 + dataSize);

  buffer.write('RIFF', 0);
  buffer.writeUInt32LE(36 + dataSize, 4);
  buffer.write('WAVE', 8);
  buffer.write('fmt ', 12);
  buffer.writeUInt32LE(16, 16);
  buffer.writeUInt16LE(1, 20);
  buffer.writeUInt16LE(channelCount, 22);
  buffer.writeUInt32LE(sampleRate, 24);
  buffer.writeUInt32LE(sampleRate * channelCount * bytesPerSample, 28);
  buffer.writeUInt16LE(channelCount * bytesPerSample, 32);
  buffer.writeUInt16LE(8 * bytesPerSample, 34);
  buffer.write('data', 36);
  buffer.writeUInt32LE(dataSize, 40);

  for (let i = 0; i < sampleCount; i++) {
    const sample = Math.round(Math.sin((2 * Math.PI * 440 * i) / sampleRate) * 32767 * 0.25);
    buffer.writeInt16LE(sample, 44 + i * bytesPerSample);
  }

  return buffer;
}
