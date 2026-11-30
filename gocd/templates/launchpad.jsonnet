local launchpad = import './pipelines/launchpad.libsonnet';
local pipedream = import 'github.com/getsentry/gocd-jsonnet/libs/pipedream.libsonnet';

local pipedream_config = {
  name: 'launchpad',
  auto_deploy: true,
  exclude_regions: [
    'customer-1',
    'customer-2',
    'customer-3',
    'customer-4',
    'customer-7',
  ],
  materials: {
    launchpad_repo: {
      git: 'git@github.com:getsentry/launchpad.git',
      shallow_clone: true,
      auto_update: true,
      branch: 'main',
      destination: 'launchpad',
    },
  },
  rollback: {
    material_name: 'launchpad_repo',
    stage: 'deploy-primary',
    elastic_profile_id: 'launchpad',
  },
};

// Deploy s4s2 first, then fan out to every other region in parallel
// (s4s2 -> {de, us}) instead of chaining s4s2 -> de -> us.
// parallel=true renders each region pipeline with only the repo material;
// we then make every non-canary region wait on s4s2's final stage.
local pipeline_prefix = 'deploy-' + pipedream_config.name + '-';
local canary_pipeline = pipeline_prefix + 's4s2';
local canary_stage = 'pipeline-complete';

local fan_out_from_canary(pipelines) = {
  [name]: if std.startsWith(name, pipeline_prefix) && name != canary_pipeline then
    pipelines[name] {
      materials+: {
        [canary_pipeline + '-' + canary_stage]: {
          pipeline: canary_pipeline,
          stage: canary_stage,
        },
      },
    }
  else
    pipelines[name]
  for name in std.objectFields(pipelines)
};

local rendered = pipedream.render(pipedream_config, launchpad, parallel=true);

if std.extVar('output-files') then
  {
    [file]: rendered[file] { pipelines: fan_out_from_canary(rendered[file].pipelines) }
    for file in std.objectFields(rendered)
  }
else
  rendered { pipelines: fan_out_from_canary(rendered.pipelines) }
