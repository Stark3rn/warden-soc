from soc_agent import SOCAgent

def afficher_menu():
    print("\n" + "="*60)
    print("                    WARDEN SOC")
    print("="*60)
    print("1. Lancer une analyse ponctuelle")
    print("2. Démarrer la surveillance continue")
    print("3. Exporter l'état système dans un fichier")
    print("4. Afficher les statistiques des alertes")
    print("5. Quitter")
    print("="*60)

def main():
    print("\n*** Initialisation de l'Agent SOC ***")
    agent = SOCAgent()
    
    while True:
        afficher_menu()
        choix = input("\nVotre choix: ")
        
        if choix == "1":
            agent.run_single_analysis()
            input("\nAppuyez sur Entrée pour continuer...")
            
        elif choix == "2":
            intervalle = input("Intervalle de surveillance en secondes (défaut: 10): ")
            try:
                intervalle = int(intervalle) if intervalle else 10
            except ValueError:
                intervalle = 10
            agent.run_continuous_monitoring(interval=intervalle)
            
        elif choix == "3":
            filename = input("Nom du fichier (défaut: system_state.txt): ")
            filename = filename if filename else "system_state.txt"
            agent.export_system_state(filename)
            input("\nAppuyez sur Entrée pour continuer...")
            
        elif choix == "4":
            agent.show_statistics()
            input("\nAppuyez sur Entrée pour continuer...")
            
        elif choix == "5":
            print("\n[SOC Agent] Arrêt de l'agent...")
            print(f"Total d'alertes générées durant cette session: {len(agent.alerts)}")
            print("Au revoir!\n")
            break
            
        else:
            print("\n[!] Choix invalide. Veuillez réessayer.")
            input("Appuyez sur Entrée pour continuer...")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[SOC Agent] Programme interrompu par l'utilisateur")
    except Exception as e:
        print(f"\n[ERREUR] Une erreur s'est produite: {e}")