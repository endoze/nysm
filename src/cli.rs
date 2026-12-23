#![deny(missing_docs)]
use crate::client::QuerySecrets;
use crate::error::NysmError;
use bat::PrettyPrinter;
use clap::ValueEnum;
use clap::{Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::io::IsTerminal;
use tempfile::TempDir;

/// This struct defines the main command line interface for Nysm.
#[derive(Parser)]
#[command(author, version, about, long_about = None)]
#[command(propagate_version = true)]
pub struct ArgumentParser {
  /// Which provider to use
  #[command(subcommand)]
  pub provider: Providers,
}

/// Available secret providers as subcommands
#[derive(Subcommand, Debug)]
pub enum Providers {
  /// AWS Secrets Manager
  Aws(AwsCommand),
  /// GitHub Actions Secrets
  Github(GitHubCommand),
  /// Doppler Secrets Management
  Doppler(DopplerCommand),
  /// Google Cloud Secret Manager
  #[command(alias = "google")]
  Gcp(GcpCommand),
}

/// AWS provider command and arguments
#[derive(Args, Debug)]
pub struct AwsCommand {
  /// AWS region to retrieve secrets from
  #[arg(short, long)]
  pub region: Option<String>,
  /// Which subcommand to use
  #[command(subcommand)]
  pub command: Commands,
}

/// GitHub provider command and arguments
#[derive(Args, Debug)]
pub struct GitHubCommand {
  /// GitHub personal access token (can also be set via GITHUB_TOKEN env var)
  #[arg(long, env = "GITHUB_TOKEN")]
  pub token: Option<String>,
  /// GitHub repository owner (user or organization)
  #[arg(long)]
  pub owner: String,
  /// GitHub repository name
  #[arg(long)]
  pub repo: String,
  /// Which subcommand to use
  #[command(subcommand)]
  pub command: Commands,
}

/// Doppler provider command and arguments
#[derive(Args, Debug)]
pub struct DopplerCommand {
  /// Doppler service token (can also be set via DOPPLER_TOKEN env var)
  #[arg(long, env = "DOPPLER_TOKEN")]
  pub token: Option<String>,
  /// Doppler project name
  #[arg(long)]
  pub project: String,
  /// Doppler config/environment name (e.g., "dev", "staging", "prod")
  #[arg(long)]
  pub config: String,
  /// Which subcommand to use
  #[command(subcommand)]
  pub command: Commands,
}

/// Google Cloud provider command and arguments
#[derive(Args, Debug)]
pub struct GcpCommand {
  /// Google Cloud project ID (can also be set via GOOGLE_CLOUD_PROJECT env var)
  #[arg(long, env = "GOOGLE_CLOUD_PROJECT")]
  pub project: String,
  /// Which subcommand to use
  #[command(subcommand)]
  pub command: Commands,
}

/// This enum defines the main command line subcommands for Nysm.
#[derive(Subcommand, PartialEq, Debug)]
pub enum Commands {
  /// Retrieve a list of secrets
  List(List),
  /// Edit the value of a specific secret
  Edit(Edit),
  /// Show the value of a specific secret
  Show(Show),
  /// Create a new secret
  Create(Create),
  /// Delete a secret
  Delete(Delete),
}

/// Retrieve a list of secrets
#[derive(Args, PartialEq, Debug)]
pub struct List {}

/// Edit the value of a specific secret
#[derive(Args, PartialEq, Debug)]
pub struct Edit {
  /// ID of the secret to edit
  pub secret_id: String,
  #[clap(
    value_enum,
    short = 'f',
    long = "secret-format",
    default_value = "json"
  )]
  /// Format of the secret as stored by the provider
  pub secret_format: DataFormat,
  /// Format to edit the secret in
  #[clap(value_enum, short = 'e', long = "edit-format", default_value = "yaml")]
  pub edit_format: DataFormat,
}

/// Show the value of a specific secret
#[derive(Args, PartialEq, Debug)]
pub struct Show {
  /// ID of the secret to edit
  pub secret_id: String,
  /// Format to print the secret in
  #[clap(value_enum, short = 'p', long = "print-format", default_value = "yaml")]
  pub print_format: DataFormat,
  #[clap(
    value_enum,
    short = 'f',
    long = "secret-format",
    default_value = "json"
  )]
  /// Format of the secret as stored by the provider
  pub secret_format: DataFormat,
}

/// Create a new secret
#[derive(Args, PartialEq, Debug)]
pub struct Create {
  /// ID of the secret to create
  pub secret_id: String,
  /// Description of the secret
  #[clap(short = 'd', long = "description")]
  pub description: Option<String>,
  /// Format of the secret as stored by the provider
  #[clap(
    value_enum,
    short = 'f',
    long = "secret-format",
    default_value = "json"
  )]
  pub secret_format: DataFormat,
  /// Format to edit the secret in
  #[clap(value_enum, short = 'e', long = "edit-format", default_value = "yaml")]
  pub edit_format: DataFormat,
}

/// Delete a secret
#[derive(Args, PartialEq, Debug)]
pub struct Delete {
  /// ID of the secret to delete
  pub secret_id: String,
}

/// Enum to describe the different data formats that can be used with Secrets
#[derive(Clone, Debug, Deserialize, Serialize, ValueEnum, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum DataFormat {
  /// Json format
  Json,
  /// Yaml format
  Yaml,
  /// Plaintext format
  Text,
}

impl std::fmt::Display for DataFormat {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    std::fmt::Debug::fmt(self, f)
  }
}

impl ArgumentParser {
  /// Runs the given subcommand and uses the provided client
  ///
  /// # Arguments
  /// * `client` - Trait object that implements [QuerySecrets]
  /// * `command` - The command to execute
  ///
  #[cfg(not(tarpaulin_include))]
  pub async fn run_subcommand(client: Box<dyn QuerySecrets>, command: &Commands) {
    let result = match command {
      Commands::List(args) => {
        let result = list(&*client, args).await;

        match result {
          Ok(list) => println!("{}", list),
          Err(error) => println!("{}", error),
        }

        Ok(())
      }
      Commands::Edit(args) => edit(&*client, args).await,
      Commands::Show(args) => show(&*client, args).await,
      Commands::Create(args) => create(&*client, args).await,
      Commands::Delete(args) => delete(&*client, args).await,
    };

    if let Err(error) = result {
      println!("{}", error);
    }
  }
}

async fn list(client: &dyn QuerySecrets, _args: &List) -> Result<String, NysmError> {
  let secrets_list = client.secrets_list().await?;

  Ok(secrets_list.table_display())
}

async fn show(client: &dyn QuerySecrets, args: &Show) -> Result<(), NysmError> {
  if !client.supports_read() {
    return Err(NysmError::SecretNotReadable);
  }

  let secret_value = client.secret_value(args.secret_id.clone()).await?;

  let formatted_secret = reformat_data(
    &secret_value.secret,
    &args.secret_format,
    &args.print_format,
  )?;

  let _ = pretty_print(formatted_secret, &args.print_format);

  Ok(())
}

async fn edit(client: &dyn QuerySecrets, args: &Edit) -> Result<(), NysmError> {
  if client.supports_read() {
    let secret_value = client.secret_value(args.secret_id.clone()).await?;

    if let Ok(dir) = temporary_directory() {
      let update_contents = launch_editor(
        secret_value.secret,
        dir,
        &args.secret_format,
        &args.edit_format,
      )?;

      if let Some(contents) = update_contents {
        let _ = client
          .update_secret_value(args.secret_id.clone(), contents)
          .await?;
      }
    }
  } else {
    let template = match args.edit_format {
      DataFormat::Json => "{}".to_string(),
      DataFormat::Yaml => "# Enter new secret value below\n".to_string(),
      DataFormat::Text => "".to_string(),
    };

    if let Ok(dir) = temporary_directory() {
      let update_contents =
        launch_editor(template.clone(), dir, &args.edit_format, &args.edit_format)?;

      if let Some(contents) = update_contents {
        if contents == template {
          println!("No changes made, skipping update.");
        } else {
          println!("Warning: This will completely replace the existing secret.");
          let formatted_contents =
            reformat_data(&contents, &args.edit_format, &args.secret_format)?;
          let _ = client
            .update_secret_value(args.secret_id.clone(), formatted_contents)
            .await?;
        }
      }
    }
  }

  Ok(())
}

async fn create(client: &dyn QuerySecrets, args: &Create) -> Result<(), NysmError> {
  if let Ok(dir) = temporary_directory() {
    let initial_content = match args.edit_format {
      DataFormat::Json => "{}".to_string(),
      DataFormat::Yaml => "".to_string(),
      DataFormat::Text => "".to_string(),
    };

    let secret_contents =
      launch_editor(initial_content, dir, &args.edit_format, &args.edit_format)?;

    if let Some(contents) = secret_contents {
      let formatted_contents = reformat_data(&contents, &args.edit_format, &args.secret_format)?;
      let _ = client
        .create_secret(
          args.secret_id.clone(),
          formatted_contents,
          args.description.clone(),
        )
        .await?;
    }
  }

  Ok(())
}

async fn delete(client: &dyn QuerySecrets, args: &Delete) -> Result<(), NysmError> {
  let _ = client.delete_secret(args.secret_id.clone()).await?;

  Ok(())
}

/// YAML parsing options that keep values typed the way nysm has always read
/// them: YAML 1.2 booleans only, `0755`, `1_000` and `0XFF` stay strings, last
/// duplicate key wins, and errors carry no snippet of the (secret) input.
fn yaml_parse_options() -> serde_saphyr::Options {
  serde_saphyr::options! {
    duplicate_keys: serde_saphyr::DuplicateKeyPolicy::LastWins,
    leading_zero_numbers_as_strings: true,
    allow_numeric_underscores: false,
    lowercase_radix_prefixes_only: true,
    strict_booleans: true,
    non_finite_float_policy: serde_saphyr::options::NonFiniteFloatPolicy::PassThrough,
    with_snippet: false,
  }
}

/// YAML output options: lists indented under their key and long single-line
/// strings kept on one line instead of folded.
fn yaml_print_options() -> serde_saphyr::SerializerOptions {
  serde_saphyr::ser_options! {
    compact_list_indent: false,
    folded_wrap_chars: usize::MAX,
  }
}

fn reformat_data(
  content: &str,
  source_format: &DataFormat,
  destination_format: &DataFormat,
) -> Result<String, NysmError> {
  Ok(match source_format {
    DataFormat::Json => {
      let json_value: serde_json::Value = serde_json::from_str(content)?;

      match destination_format {
        DataFormat::Json => serde_json::to_string_pretty(&json_value)?,
        DataFormat::Yaml => {
          let mut yaml = serde_saphyr::to_string_with_options(&json_value, yaml_print_options())
            .map_err(<serde_saphyr::Error as serde::de::Error>::custom)?;

          if !yaml.ends_with('\n') {
            yaml.push('\n');
          }

          yaml
        }
        DataFormat::Text => String::from(content),
      }
    }
    DataFormat::Yaml => match destination_format {
      DataFormat::Yaml => {
        serde_saphyr::from_str_with_options::<serde::de::IgnoredAny>(
          content,
          yaml_parse_options(),
        )?;
        String::from(content)
      }
      DataFormat::Json => {
        let yaml_value: serde_json::Value =
          serde_saphyr::from_str_with_options(content, yaml_parse_options())?;
        serde_json::to_string_pretty(&yaml_value)?
      }
      DataFormat::Text => String::from(content),
    },
    DataFormat::Text => String::from(content),
  })
}

/// Pretty prints a string with bat.
///
/// # Arguments
/// * `content` - String to be pretty printed
/// * `print_format` - Format to print the string as
///
/// # Returns
/// Returns a result with either an empty tuple or a NysmError. This can error if
/// bat has trouble printing in the specified format.
#[cfg(not(tarpaulin_include))]
fn pretty_print(content: String, print_format: &DataFormat) -> Result<(), NysmError> {
  if std::io::stdout().is_terminal() {
    let language_string = print_format.to_string();
    let mut printer = PrettyPrinter::new();
    let _printer = match print_format {
      DataFormat::Yaml | DataFormat::Json => printer.language(&language_string),
      _ => &mut printer,
    };

    #[allow(unused)]
    #[cfg(not(test))]
    let _ = _printer
      .grid(true)
      .line_numbers(true)
      .paging_mode(bat::PagingMode::QuitIfOneScreen)
      .pager("less")
      .theme("OneHalfDark")
      .input_from_bytes(content.as_bytes())
      .print()?;
  } else {
    println!("{}", content);
  }

  Ok(())
}

/// This method is designed to open up an editor with contents from a secret.
///
/// # Arguments
/// * `contents` - String contents to open up in an editor
/// * `path` - Temporary directory to save the contents of the file to when editing a secret
/// * `secret_format` - Format of the secret as given by the secret provider
/// * `edit_format` - Format of the secret to use while editing the secret in an editor
///
/// # Returns
/// Returns a result containing the changes to the contents originally passed into the method.
/// Can error if any IO operation fails (read/write of the temporary file).
///
fn launch_editor<P>(
  contents: String,
  path: P,
  secret_format: &DataFormat,
  edit_format: &DataFormat,
) -> Result<Option<String>, NysmError>
where
  P: AsRef<std::path::Path>,
{
  let language_string = edit_format.to_string().to_lowercase();
  let file_path = path.as_ref().join("data").with_extension(language_string);

  let file_contents = reformat_data(&contents, secret_format, edit_format)?;
  std::fs::write(&file_path, file_contents)?;

  let mut editor = match std::env::var("EDITOR") {
    Ok(editor) => editor,
    Err(_) => String::from("vim"),
  };

  editor.push(' ');
  editor.push_str(&file_path.to_string_lossy());

  #[cfg(test)]
  editor.insert_str(0, "vim(){ :; }; ");

  std::process::Command::new("/usr/bin/env")
    .arg("sh")
    .arg("-c")
    .arg(editor)
    .spawn()
    .expect("Error: Failed to run editor")
    .wait()
    .expect("Error: Editor returned a non-zero status");

  let file_contents: String = std::fs::read_to_string(file_path)?;
  let json_data = reformat_data(&file_contents, edit_format, secret_format)?;

  if json_data.eq(&contents) {
    println!("It seems the file hasn't changed, not persisting changes.");

    Ok(None)
  } else {
    Ok(Some(json_data))
  }
}

fn temporary_directory() -> std::io::Result<TempDir> {
  TempDir::new()
}

#[cfg(test)]
mod tests {
  use super::*;
  use futures::FutureExt;
  use lazy_static::lazy_static;
  use serde_json::json;
  use std::env::VarError;
  use std::future::Future;
  use std::panic::AssertUnwindSafe;
  use std::panic::{RefUnwindSafe, UnwindSafe};
  use std::{env, panic};

  lazy_static! {
    static ref SERIAL_TEST: tokio::sync::Mutex<()> = Default::default();
  }

  /// Sets environment variables to the given value for the duration of the closure.
  /// Restores the previous values when the closure completes or panics, before unwinding the panic.
  pub async fn async_with_env_vars<F>(kvs: Vec<(&str, Option<&str>)>, closure: F)
  where
    F: Future<Output = ()> + UnwindSafe + RefUnwindSafe,
  {
    let guard = SERIAL_TEST.lock().await;
    let mut old_kvs: Vec<(&str, Result<String, VarError>)> = Vec::new();

    for (k, v) in kvs {
      let old_v = env::var(k);
      old_kvs.push((k, old_v));
      match v {
        None => unsafe { env::remove_var(k) },
        Some(v) => unsafe { env::set_var(k, v) },
      }
    }

    match closure.catch_unwind().await {
      Ok(_) => {
        for (k, v) in old_kvs {
          reset_env(k, v);
        }
      }
      Err(err) => {
        for (k, v) in old_kvs {
          reset_env(k, v);
        }
        drop(guard);
        panic::resume_unwind(err);
      }
    }
  }

  fn reset_env(k: &str, old: Result<String, VarError>) {
    if let Ok(v) = old {
      unsafe { env::set_var(k, v) };
    } else {
      unsafe { env::remove_var(k) };
    }
  }

  type TestResult = Result<(), Box<dyn std::error::Error>>;

  mod reformat_data {
    use super::*;

    #[test]
    fn from_json_to_yaml() -> TestResult {
      let data = r#"{"banana": true, "apple": false}"#;
      let expected = "apple: false\nbanana: true\n";

      let result = reformat_data(data, &DataFormat::Json, &DataFormat::Yaml)?;

      assert_eq!(expected, result);

      Ok(())
    }

    #[test]
    fn from_json_to_json() -> TestResult {
      let data = r#"{"banana": true, "apple": false}"#;
      let json_value = json!({
        "apple": false,
        "banana": true,
      });
      let expected = serde_json::to_string_pretty(&json_value)?;

      let result = reformat_data(data, &DataFormat::Json, &DataFormat::Json)?;

      assert_eq!(expected, result);

      Ok(())
    }

    #[test]
    fn from_json_to_text() -> TestResult {
      let data = r#"{"apple":false,"banana":true}"#;
      let expected = json!({
        "apple": false,
        "banana": true,
      })
      .to_string();

      let result = reformat_data(data, &DataFormat::Json, &DataFormat::Text)?;

      assert_eq!(expected, result);

      Ok(())
    }

    #[test]
    fn from_yaml_to_json() -> TestResult {
      let yaml_string = r#"apple: false
banana: true
"#;
      let json_value = json!({
        "apple": false,
        "banana": true,
      });
      let expected = serde_json::to_string_pretty(&json_value)?;

      let result = reformat_data(yaml_string, &DataFormat::Yaml, &DataFormat::Json)?;

      assert_eq!(expected, result);

      Ok(())
    }

    #[test]
    fn from_yaml_to_yaml() -> TestResult {
      let yaml_string = r#"apple: false
banana: true
"#;
      let expected = "apple: false\nbanana: true\n";

      let result = reformat_data(yaml_string, &DataFormat::Yaml, &DataFormat::Yaml)?;

      assert_eq!(expected, result);

      Ok(())
    }

    #[test]
    fn from_yaml_to_text() -> TestResult {
      let yaml_string = r#"apple: false
banana: true
"#;
      let expected = "apple: false\nbanana: true\n";

      let result = reformat_data(yaml_string, &DataFormat::Yaml, &DataFormat::Text)?;

      assert_eq!(expected, result);

      Ok(())
    }

    #[test]
    fn from_yaml_with_trailing_whitespace_to_json() -> TestResult {
      let yaml_string = "application.yml: |-\n  banana: false \n  apple: true\n  flasdjfljasdlfjalsd: alsdkjflasjdflajdslf\n";

      let result = reformat_data(yaml_string, &DataFormat::Yaml, &DataFormat::Json)?;

      assert!(result.contains("banana: false \\napple: true"));

      Ok(())
    }

    #[test]
    fn from_yaml_to_json_keeps_yaml_1_1_scalars_as_strings() -> TestResult {
      let yaml_string = "a: yes\nb: off\nc: 0755\nd: 1_000\ne: true\nf: 42\ng: 0XFF\n";
      let expected = serde_json::to_string_pretty(&json!({
        "a": "yes",
        "b": "off",
        "c": "0755",
        "d": "1_000",
        "e": true,
        "f": 42,
        "g": "0XFF",
      }))?;

      let result = reformat_data(yaml_string, &DataFormat::Yaml, &DataFormat::Json)?;

      assert_eq!(expected, result);

      Ok(())
    }

    #[test]
    fn from_yaml_to_json_keeps_last_duplicate_key() -> TestResult {
      let result = reformat_data("a: 1\na: 2\n", &DataFormat::Yaml, &DataFormat::Json)?;

      assert_eq!(serde_json::to_string_pretty(&json!({"a": 2}))?, result);

      Ok(())
    }

    #[test]
    fn from_json_to_yaml_indents_lists_and_quotes_ambiguous_strings() -> TestResult {
      let data = r#"{"list": [1, {"x": "yes"}], "pin": "0755"}"#;
      let expected = "list:\n  - 1\n  - x: \"yes\"\npin: \"0755\"\n";

      let result = reformat_data(data, &DataFormat::Json, &DataFormat::Yaml)?;

      assert_eq!(expected, result);

      Ok(())
    }

    #[test]
    fn json_round_trips_through_yaml() -> TestResult {
      let data = serde_json::to_string_pretty(&json!({
        "pem": "-----BEGIN KEY-----\nabc\n-----END KEY-----\n",
        "crlf": "a\r\nb",
        "token": "x".repeat(120),
        "flags": ["yes", "no", "on", "off", "null", "~", ""],
      }))?;

      let yaml = reformat_data(&data, &DataFormat::Json, &DataFormat::Yaml)?;
      let result = reformat_data(&yaml, &DataFormat::Yaml, &DataFormat::Json)?;

      assert_eq!(data, result);

      Ok(())
    }

    #[test]
    fn from_text() -> TestResult {
      let text = "This is a plain string with no data structure.";
      let expected = "This is a plain string with no data structure.";

      let result = reformat_data(text, &DataFormat::Text, &DataFormat::Text)?;

      assert_eq!(expected, result);

      Ok(())
    }
  }

  #[test]
  fn data_format_display() -> TestResult {
    assert_eq!(format!("{}", DataFormat::Json), "Json");
    assert_eq!(format!("{}", DataFormat::Yaml), "Yaml");
    assert_eq!(format!("{}", DataFormat::Text), "Text");

    Ok(())
  }

  #[test]
  fn test_yaml_with_mixed_whitespace_fixture() -> TestResult {
    let fixture_path = "tests/fixtures/mixed_whitespace.yml";
    let problematic_yaml =
      std::fs::read_to_string(fixture_path).expect("Failed to read fixture file");

    let result = reformat_data(&problematic_yaml, &DataFormat::Yaml, &DataFormat::Json)?;

    assert!(result.contains("application.yml"));
    assert!(result.contains("banana: false \\n"));

    let reprinted = reformat_data(&result, &DataFormat::Json, &DataFormat::Yaml)?;

    assert!(reprinted.contains("application.yml: |-\n  banana: false \n"));

    Ok(())
  }

  #[tokio::test]
  async fn noop_yaml_edit_keeps_whitespace_in_multiline_values() {
    async_with_env_vars(
      vec![("EDITOR", None)],
      AssertUnwindSafe(async {
        let secrets = [
          json!({"token": "a \nb"}),
          json!({"token": "a\t\nb"}),
          json!({"token": "a\nb "}),
          json!({"token": "a\nb \n"}),
          json!({"cert": "l1\nl2\n", "other": "x", "token": "a \nb"}),
          json!({"cert": "l1\nl2\n", "zz_last": "x\n\n\n"}),
        ];

        for secret in secrets {
          let contents = serde_json::to_string_pretty(&secret).unwrap();
          let dir = TempDir::new().unwrap();

          let saved = launch_editor(contents, dir.path(), &DataFormat::Json, &DataFormat::Yaml);

          assert_eq!(saved.unwrap(), None, "no-op edit changed {secret}");
        }
      }),
    )
    .await;
  }

  mod argument_parsing {
    use super::*;

    #[test]
    fn aws_accepts_region() -> TestResult {
      let args = "nysm aws -r us-west-2 list".split_whitespace();
      let arg_parser = ArgumentParser::try_parse_from(args)?;

      match &arg_parser.provider {
        Providers::Aws(aws) => {
          assert_eq!(aws.region, Some("us-west-2".to_string()));
          assert!(matches!(aws.command, Commands::List(_)));
        }
        _ => panic!("Expected AWS provider"),
      }

      Ok(())
    }

    #[test]
    fn aws_sets_list_subcommand() -> TestResult {
      let args = "nysm aws list".split_whitespace();
      let arg_parser = ArgumentParser::try_parse_from(args)?;

      match &arg_parser.provider {
        Providers::Aws(aws) => {
          assert_eq!(aws.command, Commands::List(List {}));
        }
        _ => panic!("Expected AWS provider"),
      }

      Ok(())
    }

    #[test]
    fn aws_sets_show_subcommand() -> TestResult {
      let args = "nysm aws show testing-secrets".split_whitespace();
      let arg_parser = ArgumentParser::try_parse_from(args)?;

      match &arg_parser.provider {
        Providers::Aws(aws) => {
          assert_eq!(
            aws.command,
            Commands::Show(Show {
              secret_id: "testing-secrets".into(),
              print_format: DataFormat::Yaml,
              secret_format: DataFormat::Json,
            })
          );
        }
        _ => panic!("Expected AWS provider"),
      }

      Ok(())
    }

    #[test]
    fn aws_sets_edit_subcommand() -> TestResult {
      let args = "nysm aws edit testing-secrets".split_whitespace();
      let arg_parser = ArgumentParser::try_parse_from(args)?;

      match &arg_parser.provider {
        Providers::Aws(aws) => {
          assert_eq!(
            aws.command,
            Commands::Edit(Edit {
              secret_id: "testing-secrets".into(),
              edit_format: DataFormat::Yaml,
              secret_format: DataFormat::Json,
            })
          );
        }
        _ => panic!("Expected AWS provider"),
      }

      Ok(())
    }

    #[test]
    fn aws_sets_create_subcommand() -> TestResult {
      let args = "nysm aws create new-secret".split_whitespace();
      let arg_parser = ArgumentParser::try_parse_from(args)?;

      match &arg_parser.provider {
        Providers::Aws(aws) => {
          assert_eq!(
            aws.command,
            Commands::Create(Create {
              secret_id: "new-secret".into(),
              description: None,
              edit_format: DataFormat::Yaml,
              secret_format: DataFormat::Json,
            })
          );
        }
        _ => panic!("Expected AWS provider"),
      }

      Ok(())
    }

    #[test]
    fn aws_sets_create_subcommand_with_description() -> TestResult {
      let args = vec!["nysm", "aws", "create", "new-secret", "-d", "Test secret"];
      let arg_parser = ArgumentParser::try_parse_from(args)?;

      match &arg_parser.provider {
        Providers::Aws(aws) => {
          assert_eq!(
            aws.command,
            Commands::Create(Create {
              secret_id: "new-secret".into(),
              description: Some("Test secret".into()),
              edit_format: DataFormat::Yaml,
              secret_format: DataFormat::Json,
            })
          );
        }
        _ => panic!("Expected AWS provider"),
      }

      Ok(())
    }

    #[test]
    fn aws_sets_delete_subcommand() -> TestResult {
      let args = "nysm aws delete test-secret".split_whitespace();
      let arg_parser = ArgumentParser::try_parse_from(args)?;

      match &arg_parser.provider {
        Providers::Aws(aws) => {
          assert_eq!(
            aws.command,
            Commands::Delete(Delete {
              secret_id: "test-secret".into(),
            })
          );
        }
        _ => panic!("Expected AWS provider"),
      }

      Ok(())
    }

    #[test]
    fn github_accepts_all_options() -> TestResult {
      let args = vec![
        "nysm",
        "github",
        "--token",
        "ghp_123456",
        "--owner",
        "myorg",
        "--repo",
        "myrepo",
        "list",
      ];
      let arg_parser = ArgumentParser::try_parse_from(args)?;

      match &arg_parser.provider {
        Providers::Github(github) => {
          assert_eq!(github.token, Some("ghp_123456".to_string()));
          assert_eq!(github.owner, "myorg");
          assert_eq!(github.repo, "myrepo");
          assert!(matches!(github.command, Commands::List(_)));
        }
        _ => panic!("Expected GitHub provider"),
      }

      Ok(())
    }

    #[test]
    fn github_requires_owner_and_repo() -> TestResult {
      let args = vec!["nysm", "github", "list"];
      let result = ArgumentParser::try_parse_from(args);

      assert!(result.is_err());

      Ok(())
    }

    #[test]
    fn doppler_accepts_all_options() -> TestResult {
      let args = vec![
        "nysm",
        "doppler",
        "--token",
        "dp.st.123456",
        "--project",
        "myproject",
        "--config",
        "production",
        "list",
      ];
      let arg_parser = ArgumentParser::try_parse_from(args)?;

      match &arg_parser.provider {
        Providers::Doppler(doppler) => {
          assert_eq!(doppler.token, Some("dp.st.123456".to_string()));
          assert_eq!(doppler.project, "myproject");
          assert_eq!(doppler.config, "production");
          assert!(matches!(doppler.command, Commands::List(_)));
        }
        _ => panic!("Expected Doppler provider"),
      }

      Ok(())
    }

    #[test]
    fn doppler_requires_project_and_config() -> TestResult {
      let args = vec!["nysm", "doppler", "list"];
      let result = ArgumentParser::try_parse_from(args);

      assert!(result.is_err());

      Ok(())
    }

    #[test]
    fn gcp_accepts_project() -> TestResult {
      let args = vec!["nysm", "gcp", "--project", "my-project", "list"];
      let arg_parser = ArgumentParser::try_parse_from(args)?;

      match &arg_parser.provider {
        Providers::Gcp(gcp) => {
          assert_eq!(gcp.project, "my-project");
          assert!(matches!(gcp.command, Commands::List(_)));
        }
        _ => panic!("Expected GCP provider"),
      }

      Ok(())
    }

    #[test]
    fn google_is_an_alias_for_gcp() -> TestResult {
      let args = vec!["nysm", "google", "--project", "my-project", "list"];
      let arg_parser = ArgumentParser::try_parse_from(args)?;

      assert!(matches!(arg_parser.provider, Providers::Gcp(_)));

      Ok(())
    }

    #[tokio::test]
    async fn gcp_reads_project_from_env() -> TestResult {
      async_with_env_vars(
        vec![("GOOGLE_CLOUD_PROJECT", Some("env-project"))],
        AssertUnwindSafe(async {
          let args = vec!["nysm", "gcp", "list"];
          let arg_parser = ArgumentParser::try_parse_from(args).expect("Should parse");

          match &arg_parser.provider {
            Providers::Gcp(gcp) => assert_eq!(gcp.project, "env-project"),
            _ => panic!("Expected GCP provider"),
          }
        }),
      )
      .await;

      Ok(())
    }

    #[tokio::test]
    async fn gcp_requires_project() -> TestResult {
      async_with_env_vars(
        vec![("GOOGLE_CLOUD_PROJECT", None)],
        AssertUnwindSafe(async {
          let args = vec!["nysm", "gcp", "list"];
          let result = ArgumentParser::try_parse_from(args);

          assert!(result.is_err());
        }),
      )
      .await;

      Ok(())
    }
  }

  #[allow(clippy::field_reassign_with_default)]
  mod client {
    use super::*;
    use crate::client::{
      CreateSecretResult, DeleteSecretResult, GetSecretValueResult, ListSecretsResult, Secret,
      UpdateSecretValueResult,
    };
    use async_trait::async_trait;

    type SecretHook = Box<dyn Fn(&str) + Send + Sync>;

    #[derive(Default)]
    pub struct TestClient {
      fails_on_list_secrets: bool,
      fails_on_get_secret_value: bool,
      fails_on_update_secret_value: bool,
      fails_on_create_secret: bool,
      fails_on_delete_secret: bool,
      is_write_only: bool,
      on_create_secret: Option<SecretHook>,
      on_update_secret: Option<SecretHook>,
      on_delete_secret: Option<SecretHook>,
    }

    #[async_trait]
    impl QuerySecrets for TestClient {
      fn supports_read(&self) -> bool {
        !self.is_write_only
      }

      async fn secrets_list(&self) -> Result<ListSecretsResult, NysmError> {
        if self.fails_on_list_secrets {
          return Err(NysmError::ListSecretsFailed("Test error".to_string()));
        }

        Ok(ListSecretsResult {
          entries: vec![Secret {
            name: Some("secret-one".into()),
            uri: Some("some-unique-id-one".into()),
            description: Some("blah blah blah".into()),
          }],
        })
      }

      async fn secret_value(&self, _secret_id: String) -> Result<GetSecretValueResult, NysmError> {
        if self.is_write_only {
          return Err(NysmError::SecretNotReadable);
        }

        if self.fails_on_get_secret_value {
          return Err(NysmError::GetSecretValueFailed("Test error".to_string()));
        }

        let secret_value = json!({
          "apple": true,
          "banana": false,
        });

        let secret_value = serde_json::to_string_pretty(&secret_value)?;

        Ok(GetSecretValueResult {
          secret: secret_value,
        })
      }

      async fn update_secret_value(
        &self,
        _secret_id: String,
        secret_value: String,
      ) -> Result<UpdateSecretValueResult, NysmError> {
        if self.fails_on_update_secret_value {
          return Err(NysmError::UpdateSecretFailed("Test error".to_string()));
        }

        if let Some(callback) = &self.on_update_secret {
          callback(&secret_value);
        }

        Ok(UpdateSecretValueResult {
          name: Some("testy-test-secret".into()),
          uri: Some("some-unique-id".into()),
          version_id: Some("definitely-a-new-version-id".into()),
        })
      }

      async fn create_secret(
        &self,
        _secret_id: String,
        secret_value: String,
        _description: Option<String>,
      ) -> Result<CreateSecretResult, NysmError> {
        if self.fails_on_create_secret {
          return Err(NysmError::CreateSecretFailed("Test error".to_string()));
        }

        if let Some(callback) = &self.on_create_secret {
          callback(&secret_value);
        }

        Ok(CreateSecretResult {
          name: Some("new-test-secret".into()),
          uri: Some("some-new-unique-id".into()),
          version_id: Some("new-secret-version-id".into()),
        })
      }

      async fn delete_secret(&self, secret_id: String) -> Result<DeleteSecretResult, NysmError> {
        if self.fails_on_delete_secret {
          return Err(NysmError::DeleteSecretFailed("Test error".to_string()));
        }

        if let Some(callback) = &self.on_delete_secret {
          callback(&secret_id);
        }

        Ok(DeleteSecretResult {
          name: Some("deleted-secret".into()),
          uri: Some("some-deleted-unique-id".into()),
          deletion_date: Some("2024-01-01".into()),
        })
      }
    }

    mod list_output {
      use super::*;

      #[tokio::test]
      async fn error_when_api_list_call_fails() -> TestResult {
        let mut client = TestClient::default();
        client.fails_on_list_secrets = true;

        let result = list(&client, &List {}).await;

        assert_eq!(
          result,
          Err(NysmError::ListSecretsFailed("Test error".to_string()))
        );

        Ok(())
      }

      #[tokio::test]
      async fn ok_when_list_api_call_succeeds() -> TestResult {
        let client = TestClient::default();

        let result = list(&client, &List {}).await;

        assert!(result.is_ok());

        Ok(())
      }
    }

    mod show_output {
      use super::*;

      #[tokio::test]
      async fn error_when_api_show_call_fails() -> TestResult {
        let mut client = TestClient::default();
        client.fails_on_get_secret_value = true;

        let result = show(
          &client,
          &Show {
            secret_id: "fake".into(),
            print_format: DataFormat::Json,
            secret_format: DataFormat::Json,
          },
        )
        .await;

        assert_eq!(
          result,
          Err(NysmError::GetSecretValueFailed("Test error".to_string()))
        );

        Ok(())
      }

      #[tokio::test]
      async fn ok_when_api_show_call_succeeds() -> TestResult {
        let client = TestClient::default();

        let result = show(
          &client,
          &Show {
            secret_id: "fake".into(),
            print_format: DataFormat::Json,
            secret_format: DataFormat::Json,
          },
        )
        .await;

        assert!(result.is_ok());

        Ok(())
      }

      #[tokio::test]
      async fn error_when_provider_does_not_support_read() -> TestResult {
        let mut client = TestClient::default();
        client.is_write_only = true;

        let result = show(
          &client,
          &Show {
            secret_id: "write-only-secret".into(),
            print_format: DataFormat::Yaml,
            secret_format: DataFormat::Json,
          },
        )
        .await;

        assert_eq!(result, Err(NysmError::SecretNotReadable));

        Ok(())
      }
    }

    mod edit_output {
      use super::*;

      #[tokio::test]
      async fn error_when_api_update_call_fails() -> TestResult {
        async_with_env_vars(
          vec![("EDITOR", Some("echo 'another: true\n' >> "))],
          AssertUnwindSafe(async {
            let mut client = TestClient::default();
            client.fails_on_update_secret_value = true;

            let result = edit(
              &client,
              &Edit {
                secret_id: "fake".into(),
                edit_format: DataFormat::Yaml,
                secret_format: DataFormat::Json,
              },
            )
            .await;

            assert_eq!(
              result,
              Err(NysmError::UpdateSecretFailed("Test error".to_string()))
            );
          }),
        )
        .await;

        Ok(())
      }

      #[tokio::test]
      async fn json_error_when_api_update_call_fails_due_to_syntax() -> TestResult {
        async_with_env_vars(
          vec![("EDITOR", Some("echo 'another: true\n' >> "))],
          AssertUnwindSafe(async {
            let client = TestClient::default();

            let result = edit(
              &client,
              &Edit {
                secret_id: "fake".into(),
                edit_format: DataFormat::Json,
                secret_format: DataFormat::Json,
              },
            )
            .await;

            assert_eq!(
              result,
              Err(NysmError::SerdeJson(
                serde_json::from_str::<String>(";;;").unwrap_err()
              ))
            );
          }),
        )
        .await;

        Ok(())
      }

      #[tokio::test]
      async fn yaml_error_when_api_update_call_fails_due_to_syntax() -> TestResult {
        async_with_env_vars(
          vec![("EDITOR", Some("echo '@invalid_yaml' >> "))],
          AssertUnwindSafe(async {
            let client = TestClient::default();

            let result = edit(
              &client,
              &Edit {
                secret_id: "fake".into(),
                edit_format: DataFormat::Yaml,
                secret_format: DataFormat::Yaml,
              },
            )
            .await;

            assert_eq!(
              result,
              Err(NysmError::SerdeYaml(
                serde_saphyr::from_str::<String>("{").unwrap_err()
              ))
            );
          }),
        )
        .await;

        Ok(())
      }

      #[tokio::test]
      async fn error_when_api_get_call_fails() -> TestResult {
        async_with_env_vars(
          vec![("EDITOR", Some("echo >/dev/null 2>&1 <<<"))],
          AssertUnwindSafe(async {
            let mut client = TestClient::default();
            client.fails_on_get_secret_value = true;

            let result = edit(
              &client,
              &Edit {
                secret_id: "fake".into(),
                edit_format: DataFormat::Json,
                secret_format: DataFormat::Json,
              },
            )
            .await;

            assert_eq!(
              result,
              Err(NysmError::GetSecretValueFailed("Test error".to_string()))
            );
          }),
        )
        .await;

        Ok(())
      }

      #[tokio::test]
      async fn ok_when_api_get_calls_succeed() -> TestResult {
        async_with_env_vars(
          vec![("EDITOR", Some("echo >/dev/null 2>&1 <<<"))],
          AssertUnwindSafe(async {
            let client = TestClient::default();

            let result = edit(
              &client,
              &Edit {
                secret_id: "fake".into(),
                edit_format: DataFormat::Json,
                secret_format: DataFormat::Json,
              },
            )
            .await;

            assert!(result.is_ok());
          }),
        )
        .await;

        Ok(())
      }

      #[tokio::test]
      async fn ok_when_no_editor_environment_variable() -> TestResult {
        async_with_env_vars(
          vec![("EDITOR", None)],
          AssertUnwindSafe(async {
            let client = TestClient::default();

            let result = edit(
              &client,
              &Edit {
                secret_id: "fake".into(),
                edit_format: DataFormat::Json,
                secret_format: DataFormat::Json,
              },
            )
            .await;

            assert!(result.is_ok());
          }),
        )
        .await;

        Ok(())
      }

      #[tokio::test]
      async fn ok_when_api_get_calls_succeed_and_no_change() -> TestResult {
        async_with_env_vars(
          vec![("EDITOR", Some("echo >/dev/null 2>&1 <<<"))],
          AssertUnwindSafe(async {
            let client = TestClient::default();

            let result = edit(
              &client,
              &Edit {
                secret_id: "secret-one".into(),
                edit_format: DataFormat::Json,
                secret_format: DataFormat::Json,
              },
            )
            .await;

            assert!(result.is_ok());
          }),
        )
        .await;

        Ok(())
      }

      #[tokio::test]
      async fn uses_correct_formats_for_editing() -> TestResult {
        async_with_env_vars(
          vec![("EDITOR", Some("echo 'updated_key: yaml_value\n' > "))],
          AssertUnwindSafe(async {
            let mut client = TestClient::default();

            client.on_update_secret = Some(Box::new(|secret_string| {
              let parsed: serde_json::Value =
                serde_json::from_str(secret_string).expect("Should be valid JSON");
              assert_eq!(parsed["updated_key"], "yaml_value");
            }));

            let result = edit(
              &client,
              &Edit {
                secret_id: "secret-one".into(),
                edit_format: DataFormat::Yaml,
                secret_format: DataFormat::Json,
              },
            )
            .await;

            assert!(result.is_ok());
          }),
        )
        .await;

        Ok(())
      }

      #[tokio::test]
      async fn write_only_provider_uses_json_template() -> TestResult {
        async_with_env_vars(
          vec![("EDITOR", Some("echo '{\"new_key\": \"new_value\"}' > "))],
          AssertUnwindSafe(async {
            let mut client = TestClient::default();
            client.is_write_only = true;
            client.on_update_secret = Some(Box::new(|secret_string| {
              let parsed: serde_json::Value =
                serde_json::from_str(secret_string).expect("Should be valid JSON");
              assert_eq!(parsed["new_key"], "new_value");
            }));

            let result = edit(
              &client,
              &Edit {
                secret_id: "write-only-secret".into(),
                edit_format: DataFormat::Json,
                secret_format: DataFormat::Json,
              },
            )
            .await;

            assert!(result.is_ok());
          }),
        )
        .await;

        Ok(())
      }

      #[tokio::test]
      async fn write_only_provider_uses_yaml_template() -> TestResult {
        async_with_env_vars(
          vec![("EDITOR", Some("echo 'key: value\nanother: true' > "))],
          AssertUnwindSafe(async {
            let mut client = TestClient::default();
            client.is_write_only = true;
            client.on_update_secret = Some(Box::new(|secret_string| {
              let parsed: serde_json::Value =
                serde_json::from_str(secret_string).expect("Should be valid JSON");
              assert_eq!(parsed["key"], "value");
              assert_eq!(parsed["another"], true);
            }));

            let result = edit(
              &client,
              &Edit {
                secret_id: "write-only-secret".into(),
                edit_format: DataFormat::Yaml,
                secret_format: DataFormat::Json,
              },
            )
            .await;

            assert!(result.is_ok());
          }),
        )
        .await;

        Ok(())
      }

      #[tokio::test]
      async fn write_only_provider_uses_text_template() -> TestResult {
        async_with_env_vars(
          vec![("EDITOR", Some("echo 'plain text secret' > "))],
          AssertUnwindSafe(async {
            let mut client = TestClient::default();
            client.is_write_only = true;
            client.on_update_secret = Some(Box::new(|secret_string| {
              assert_eq!(secret_string.trim(), "plain text secret");
            }));

            let result = edit(
              &client,
              &Edit {
                secret_id: "write-only-secret".into(),
                edit_format: DataFormat::Text,
                secret_format: DataFormat::Text,
              },
            )
            .await;

            assert!(result.is_ok());
          }),
        )
        .await;

        Ok(())
      }

      #[tokio::test]
      async fn write_only_provider_skips_update_when_no_changes() -> TestResult {
        async_with_env_vars(
          vec![("EDITOR", Some("echo '{}' > "))],
          AssertUnwindSafe(async {
            let mut client = TestClient::default();
            client.is_write_only = true;
            let update_called = std::sync::Arc::new(std::sync::Mutex::new(false));
            let update_called_clone = update_called.clone();
            client.on_update_secret = Some(Box::new(move |_| {
              *update_called_clone.lock().unwrap() = true;
            }));

            let result = edit(
              &client,
              &Edit {
                secret_id: "write-only-secret".into(),
                edit_format: DataFormat::Json,
                secret_format: DataFormat::Json,
              },
            )
            .await;

            assert!(result.is_ok());
            assert!(
              !*update_called.lock().unwrap(),
              "Update should not be called when content is unchanged"
            );
          }),
        )
        .await;

        Ok(())
      }

      #[tokio::test]
      async fn write_only_provider_cannot_read_secret() -> TestResult {
        let mut client = TestClient::default();
        client.is_write_only = true;

        let result = client.secret_value("test-secret".to_string()).await;
        assert!(matches!(result, Err(NysmError::SecretNotReadable)));

        Ok(())
      }
    }

    mod create_output {
      use super::*;

      #[tokio::test]
      async fn error_when_api_create_call_fails() -> TestResult {
        async_with_env_vars(
          vec![("EDITOR", Some("echo 'test: value\n' >> "))],
          AssertUnwindSafe(async {
            let mut client = TestClient::default();
            client.fails_on_create_secret = true;

            let result = create(
              &client,
              &Create {
                secret_id: "fake".into(),
                description: None,
                edit_format: DataFormat::Yaml,
                secret_format: DataFormat::Json,
              },
            )
            .await;

            assert_eq!(
              result,
              Err(NysmError::CreateSecretFailed("Test error".to_string()))
            );
          }),
        )
        .await;

        Ok(())
      }

      #[tokio::test]
      async fn ok_when_api_create_call_succeeds() -> TestResult {
        async_with_env_vars(
          vec![("EDITOR", Some("echo 'test: value\n' >> "))],
          AssertUnwindSafe(async {
            let client = TestClient::default();

            let result = create(
              &client,
              &Create {
                secret_id: "new-secret".into(),
                description: Some("Test description".into()),
                edit_format: DataFormat::Yaml,
                secret_format: DataFormat::Json,
              },
            )
            .await;

            assert!(result.is_ok());
          }),
        )
        .await;

        Ok(())
      }

      #[tokio::test]
      async fn ok_when_no_changes_made_in_editor() -> TestResult {
        async_with_env_vars(
          vec![("EDITOR", Some("echo >/dev/null 2>&1 <<<"))],
          AssertUnwindSafe(async {
            let client = TestClient::default();

            let result = create(
              &client,
              &Create {
                secret_id: "new-secret".into(),
                description: None,
                edit_format: DataFormat::Json,
                secret_format: DataFormat::Json,
              },
            )
            .await;

            assert!(result.is_ok());
          }),
        )
        .await;

        Ok(())
      }

      #[tokio::test]
      async fn uses_correct_formats_for_editing() -> TestResult {
        async_with_env_vars(
          vec![("EDITOR", Some("echo 'key: yaml_value\n' > "))],
          AssertUnwindSafe(async {
            let mut client = TestClient::default();

            client.on_create_secret = Some(Box::new(|secret_string| {
              let parsed: serde_json::Value =
                serde_json::from_str(secret_string).expect("Should be valid JSON");
              assert_eq!(parsed["key"], "yaml_value");
            }));

            let result = create(
              &client,
              &Create {
                secret_id: "new-secret".into(),
                description: None,
                edit_format: DataFormat::Yaml,
                secret_format: DataFormat::Json,
              },
            )
            .await;

            assert!(result.is_ok());
          }),
        )
        .await;

        Ok(())
      }
    }

    mod delete_output {
      use super::*;

      #[tokio::test]
      async fn error_when_api_delete_call_fails() -> TestResult {
        let mut client = TestClient::default();
        client.fails_on_delete_secret = true;

        let result = delete(
          &client,
          &Delete {
            secret_id: "fake".into(),
          },
        )
        .await;

        assert_eq!(
          result,
          Err(NysmError::DeleteSecretFailed("Test error".to_string()))
        );

        Ok(())
      }

      #[tokio::test]
      async fn ok_when_api_delete_call_succeeds() -> TestResult {
        let client = TestClient::default();

        let result = delete(
          &client,
          &Delete {
            secret_id: "test-secret".into(),
          },
        )
        .await;

        assert!(result.is_ok());

        Ok(())
      }

      #[tokio::test]
      async fn calls_callback_with_secret_id() -> TestResult {
        let mut client = TestClient::default();

        client.on_delete_secret = Some(Box::new(|secret_id| {
          assert_eq!(secret_id, "test-secret");
        }));

        let result = delete(
          &client,
          &Delete {
            secret_id: "test-secret".into(),
          },
        )
        .await;

        assert!(result.is_ok());

        Ok(())
      }
    }
  }
}
