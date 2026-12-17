import subprocess
from pathlib import Path
from ..classes.BasePreProcessor import BasePreProcessor
from ..classes.Registry import register_preprocessor

@register_preprocessor('ogre_preprocessor')
class OgrePreProcessor(BasePreProcessor):
    """
    Runs DFIR-Ogre (folder mode) after full archive extraction and preprocessing.
    """
    recommended = True
    importance = "Mandatory"
    speed = "Fast"
    priority = 15  # Runs after ExtractPreProcessor (0) & Restore (10), BEFORE Rename (20); CleanRegex runs last in postprocessing
    requires = ['extract']
    default_enabled = True
    hidden = True

    def run(self) -> None:
        self.logger.info("[OGRE] Launching DFIR-Ogre (folder mode)", header="START")
        try:
            folder_path = str(self.context.extracted_dir)
            case_name = str(self.context.case_name)
            computer_name = str(self.context.machine_name or "unknown")
            parsed_dir = str(self.context.parsed_dir)
            
            # Use ogre_kape.yaml for KAPE / non-ORC archives, ogre.yaml for ORC
            wapp_module_dir = Path(__file__).parent.parent
            is_kape = getattr(self.context, "archive_type", "ORC") == "KAPE" or not getattr(self.context, "is_orc", True)
            config_filename = "ogre_kape.yaml" if is_kape else "ogre.yaml"
            config_path = wapp_module_dir / "config" / config_filename
            if is_kape:
                self.logger.info("[OGRE] KAPE / non-ORC mode detected: using ogre_kape.yaml", header="INFO")
            
            custom_yaml_content = getattr(self.context, 'artefact_config', {}).get('custom_ogre_yaml_content')
            if custom_yaml_content:
                try:
                    import re
                    # Read default config to extract the mandatory output block
                    with open(config_path, 'r', encoding='utf-8') as f:
                        default_content = f.read()
                        
                    # Extract output block up to mapping:
                    output_block_match = re.search(r'^output:.*?^(?=mapping:)', default_content, re.MULTILINE | re.DOTALL)
                    if output_block_match:
                        output_str = output_block_match.group(0)
                        
                        # Remove any existing output block in custom yaml
                        custom_yaml_content = re.sub(r'^output:.*?^(?=mapping:)', '', custom_yaml_content, flags=re.MULTILINE | re.DOTALL)
                        
                        # Strip other mandatory root keys from custom yaml
                        custom_yaml_content = re.sub(r'^(output_folder|report_folder|temp_folder):.*$\n?', '', custom_yaml_content, flags=re.MULTILINE)
                        
                        # Inject default folders and output block before mapping:
                        folders_str = (
                            "output_folder: ./ogre_results\n"
                            "report_folder: ./ogre_exec_logs\n"
                            "temp_folder: ./ogre_tmp\n\n"
                        )
                        
                        if 'mapping:' in custom_yaml_content:
                            custom_yaml_content = custom_yaml_content.replace('mapping:', folders_str + output_str + 'mapping:')
                        else:
                            # Fallback if mapping: is not found in custom config
                            custom_yaml_content = folders_str + output_str + custom_yaml_content
                            
                        # Save the custom config in the parsed directory so dfir-ogre can use it
                        custom_config_path = Path(parsed_dir) / 'custom_ogre.yaml'
                        with open(custom_config_path, 'w', encoding='utf-8') as f:
                            f.write(custom_yaml_content)
                            
                        config_path = custom_config_path
                        self.logger.info(f"[OGRE] Using custom YAML configuration with enforced output structure.", header="INFO")
                except Exception as e:
                    self.logger.error(f"[OGRE] Error processing custom YAML config, falling back to default: {e}")
            
            if not config_path.exists():
                self.logger.warning(f"[OGRE] Configuration file not found at {config_path}.")
            
            cmd = [
                "dfir-ogre",
                "folder",
                "--folder", folder_path,
                "--configuration", str(config_path),
                "--computer_name", computer_name,
                "--case", case_name
            ]
            
            self.logger.info(f"[OGRE] Executing: {' '.join(cmd)}", header="INFO")
            
            # Execute in the parsed directory (self.parsed_dir) and stream output in real-time
            process = subprocess.Popen(
                cmd, 
                cwd=parsed_dir, 
                stdout=subprocess.PIPE, 
                stderr=subprocess.STDOUT, 
                text=True, 
                bufsize=1
            )
            
            for line in process.stdout:
                print(line, end="", flush=True)
                
            process.wait()
            
            if process.returncode != 0:
                ogre_dirs = [Path(parsed_dir) / "ogre_results", Path(parsed_dir) / "ogre"]
                generated_files = []
                for od in ogre_dirs:
                    if od.exists():
                        generated_files.extend(list(od.rglob("*.jsonl")))
                
                if generated_files:
                    self.logger.warning(f"[OGRE] Execution failed with code {process.returncode}, but {len(generated_files)} JSONL files were generated. Continuing in Best-Effort mode.", header="WARNING")
                else:
                    self.logger.error(f"[OGRE] Execution failed with code {process.returncode} and NO JSONL files were generated. Aborting.", header="ERROR")
                    raise RuntimeError(f"DFIR-Ogre failed with code {process.returncode} (No artifacts generated)")
            else:
                self.logger.info("[OGRE] Execution completed successfully.", header="INFO")
                
        except Exception as e:
            self.logger.error(f"[OGRE] Error: {e}", header="ERROR")
            raise e
            
        self.logger.info("[OGRE] Launching DFIR-Ogre", header="FINISHED")
